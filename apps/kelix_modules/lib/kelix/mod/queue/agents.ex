defmodule Kelix.Mod.Queue.Agents do
  @moduledoc """
  The agents table (design `docs/design/DESIGN-ACD.md`, decision 3; lot A3 of
  `docs/design/acd-plan.md`): one `Kelix.Mod.Queue.Agents` process for the whole
  module, keeping **one ETS row per member** — logged in, present, paused, live
  dialogs, reservation — read by the queue servers.

  The state is **read, not copied** (invariant 3): presence, registration and call
  occupancy stay with the modules that own them. This process only subscribes to
  their feeds and folds what they push into the row:

    * `Kelix.Mod.Presence.subscribe_presentities/2` for each domain that has a
      member — a snapshot, then `{:kelix_presence, domain, {:upsert, row}}` per
      change. The document behind a row is read back with `state_of/2`, and the
      two readings of `SIP.Presence.Doc` decide the row: `available?/1` (present)
      and `pause?/1` (the agent asks for a pause);
    * `Kelix.Mod.DialogState.subscribe_dialogs/2` for the same domains — the
      waiting calls' ringing and on-call occupancy, `{:kelix_dialogs, domain, msg}`.

  A domain added later is followed: `sync_members/1` (called by the queue service
  on every change) and a periodic sweep both recompute the wanted domains from the
  members and subscribe the new ones. A domain that stops being served is left.

  Both feeds are monitored: when `presence` or `dialog_state` restarts, every
  subscription went with it, and the process resubscribes to all its domains —
  as `Kelix.Mod.DialogState` and `Kelix.Mod.McuPresence` do.

  A **reservation** is taken in the shared reservations table with
  `:ets.insert_new/2`, keyed on the AOR: two queues asking at the same instant
  cannot both get the same agent. The owner is monitored when it is a pid, so a
  caller that dies releases its reservation on its own (invariant 2).

  ## The row

      %{aor, domain, logged_in, present, paused, dialogs, reservation, wrapup_until,
        external, invalid, activity}

  `dialogs` is `%{callid => row}` of the live (non-terminated) dialog rows of the
  AOR. `logged_in` is runtime state set by the login script (lot A5) through
  `login/1`; `wrapup_until` is the wrap-up deadline the queue server (lot A4)
  poses through `set_wrapup/2`. `external` is the queue domain of an external
  member (an agent behind a third-party proxy, `acd-proxy-exterieur.md`) — its
  presence, login and activity are read on that domain, where the proxy reports
  them —, `invalid` the reason the queue service computed for it, and `activity`
  the RPID activity of its panel row. `state/1` folds the row into what `show`
  renders: `:invalid`, `:absent`, `:paused`, `:on_call`, `:ringing`, `:wrapup`,
  `:logged_out`, `:available`.
  """
  use GenServer
  require Logger

  alias Kelix.Mod.{DialogState, Presence}

  @table __MODULE__
  @reservations Module.concat(__MODULE__, Reservations)

  @sweep_ms 5_000
  @retry_ms 1_000

  @ringing_states [:trying, :proceeding, :early]

  # state:
  #   members          MapSet of normalized aor strings ("user@domain")
  #   external         %{aor => queue domain} of the external members (an agent
  #                    behind a third-party proxy, acd-proxy-exterieur.md): its
  #                    presence is read on the queue's domain, where the proxy
  #                    reports it, never on its own AOR's domain
  #   external_index   %{{queue domain, user part} => aor}, the reading of the
  #                    line above at the panel pushes
  #   presence_domains MapSet of domain names subscribed to the presence panel
  #   dialogs_domains  MapSet of domain names subscribed to the dialog feed
  #   dialog_rows      %{domain => %{callid => row}} the dialog rows last pushed
  #   presence_mon     monitor ref of the presence module, nil when not running
  #   dialog_mon       monitor ref of the dialog_state module, nil when not running
  #   res_mons         %{monitor_ref => aor} of the reservation owners watched
  defstruct members: MapSet.new(),
            external: %{},
            external_index: %{},
            presence_domains: MapSet.new(),
            dialogs_domains: MapSet.new(),
            dialog_rows: %{},
            presence_mon: nil,
            dialog_mon: nil,
            res_mons: %{},
            retrying: false,
            retry_ms: @retry_ms,
            sweep_ms: @sweep_ms

  @type aor :: String.t()
  @type row :: %{
          aor: aor,
          domain: String.t(),
          logged_in: boolean,
          present: boolean,
          paused: boolean,
          dialogs: %{String.t() => map},
          reservation: term | nil,
          wrapup_until: integer | nil,
          external: String.t() | nil,
          invalid: String.t() | nil,
          activity: String.t() | nil
        }
  @type state :: :absent | :available | :ringing | :on_call | :paused | :logged_out | :wrapup | :invalid

  def start_link(opts \\ []), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  def child_spec(opts) when is_list(opts) do
    %{id: __MODULE__, start: {__MODULE__, :start_link, [opts]}}
  end

  # ── facades ─────────────────────────────────────────────────────────────────

  @doc """
  The members the queues currently declare, as normalized aor strings — called
  by the queue service on every change of the queues. Adds rows for the new ones,
  drops the rows (and reservations) of the gone ones, and subscribes the domains
  that appear. A member added again after having been removed starts from a
  fresh row: its login and wrap-up went with the old one.

  `external` maps the aor of each **external** member (an agent behind a
  third-party proxy, `docs/design/acd-proxy-exterieur.md`) to the domain of the
  queue that declares it — the domain its presence is read on, where the proxy
  reports it. `sync_members/1` keeps the old meaning: no external member.
  """
  @spec sync_members([aor], %{aor => String.t()}) :: :ok | {:error, :down | :timeout}
  def sync_members(aors, external \\ %{}) when is_list(aors) and is_map(external),
    do: Kelix.Module.safe_call(__MODULE__, {:sync_members, aors, external})

  @doc "Every member row, sorted by aor."
  @spec members() :: [row]
  def members do
    case :ets.whereis(@table) do
      nil -> []
      tid -> tid |> :ets.tab2list() |> Enum.map(&elem(&1, 1)) |> Enum.sort_by(& &1.aor)
    end
  end

  @doc "One member row, or nil."
  @spec member(aor) :: row | nil
  def member(aor) when is_binary(aor) do
    case :ets.whereis(@table) do
      nil ->
        nil

      tid ->
        case :ets.lookup(tid, normalize(aor)) do
          [{_, row}] -> row
          [] -> nil
        end
    end
  end

  @doc """
  The state of one member, folded from its row: `:invalid` when the queue
  service computed a reason (an external member whose proxy does not match,
  `acd-proxy-exterieur.md`), `:absent` when its presence is not open, `:on_call`
  while an external member's activity is `on-the-phone` or one of its dialogs
  is confirmed, `:paused` when it asks for a pause, `:ringing` while one is
  early, `:wrapup` while the queue's wrap-up timer runs, `:logged_out` when no
  login is live, `:available` otherwise. An unknown aor is `:absent`.
  """
  @spec state(aor) :: state
  def state(aor) when is_binary(aor) do
    case member(aor) do
      nil -> :absent
      row -> fold(row)
    end
  end

  defp fold(row) do
    cond do
      row.invalid != nil -> :invalid
      not row.present -> :absent
      row.external != nil and on_the_phone?(row.activity) -> :on_call
      row.paused -> :paused
      Enum.any?(row.dialogs, fn {_id, d} -> d.state == :confirmed end) -> :on_call
      Enum.any?(row.dialogs, fn {_id, d} -> d.state in @ringing_states end) -> :ringing
      wrapup_active?(row) -> :wrapup
      not row.logged_in -> :logged_out
      true -> :available
    end
  end

  # The RPID activity of an external member's panel row, as the panel renders
  # it: the atom's own spelling (`on_the_phone`), or the wire one
  # (`on-the-phone`) when the document carried a raw string. Public so the queue
  # server's distribution reads the same reading the fold uses (`state/1`) —
  # an external member's occupancy is this activity, never its dialogs.
  @doc false
  def on_the_phone?(activity) when is_binary(activity),
    do: String.replace(activity, "-", "_") == "on_the_phone"

  def on_the_phone?(_activity), do: false

  defp wrapup_active?(row) do
    is_integer(row.wrapup_until) and row.wrapup_until > now_ms()
  end

  defp now_ms, do: System.monotonic_time(:millisecond)

  @doc """
  Mark the member logged in. Runtime state, set by the login script (lot A5
  wires the SUBSCRIBE; the setter is the whole of it) and kept on the row.
  """
  @spec login(aor) :: :ok | {:error, :unknown_member} | {:error, :down | :timeout}
  def login(aor), do: Kelix.Module.safe_call(__MODULE__, {:login, normalize(aor)})

  @doc "Mark the member logged out. Idempotent."
  @spec logout(aor) :: :ok | {:error, :down | :timeout}
  def logout(aor), do: Kelix.Module.safe_call(__MODULE__, {:logout, normalize(aor)})

  @doc """
  Set the member's wrap-up deadline (monotonic ms), or clear it with nil. The
  row is the deadline's **single source**: `state/1` folds `:wrapup` from it and
  the queue server's distribution reads it back — the timer itself stays the
  queue server's (when it starts, when it is lifted).
  """
  @spec set_wrapup(aor, integer | nil) :: :ok | {:error, :down | :timeout}
  def set_wrapup(aor, ts),
    do: Kelix.Module.safe_call(__MODULE__, {:set_wrapup, normalize(aor), ts})

  @doc """
  Set the member's `invalid` reason (a string), or clear it with nil. Computed
  by the queue service at each sync for an external member — whether its
  `ext_proxy1` / `ext_proxy2` designate a `sip-proxy` of the queue's domain
  whose claims cover the AOR's domain (`acd-proxy-exterieur.md`) —, never
  persisted: it is runtime state, read by `state/1` and the live rows.
  """
  @spec set_invalid(aor, String.t() | nil) :: :ok | {:error, :down | :timeout}
  def set_invalid(aor, reason),
    do: Kelix.Module.safe_call(__MODULE__, {:set_invalid, normalize(aor), reason})

  @doc """
  Take the reservation of one member for `owner`. `{:ok, owner}` when the
  reservation is taken, `{:error, :reserved}` when another owner holds it — two
  concurrent reservations, one wins — `{:error, :unknown_member}` when the aor
  is not a member. A pid owner is monitored: its death releases the reservation.
  """
  @spec reserve(aor, term) ::
          {:ok, term} | {:error, :reserved | :unknown_member} | {:error, :down | :timeout}
  def reserve(aor, owner),
    do: Kelix.Module.safe_call(__MODULE__, {:reserve, normalize(aor), owner})

  @doc "Release the reservation of `aor` held by `owner`. Idempotent."
  @spec release(aor, term) :: :ok | {:error, :down | :timeout}
  def release(aor, owner),
    do: Kelix.Module.safe_call(__MODULE__, {:release, normalize(aor), owner})

  @doc """
  Release every reservation owned by the queue `key` — what a server of that
  queue left behind by dying holding calls. A queue server reserves with the
  owner `{key, call}` and is the only one to release it (invariant 2): the
  server that replaces a crashed one releases them all, at its start.
  """
  @spec release_reservations(term) :: :ok | {:error, :down | :timeout}
  def release_reservations(key),
    do: Kelix.Module.safe_call(__MODULE__, {:release_reservations, key})

  @doc "Whether the member's reservation is currently held."
  @spec reserved?(aor) :: boolean
  def reserved?(aor) when is_binary(aor) do
    case :ets.whereis(@reservations) do
      nil -> false
      tid -> :ets.lookup(tid, normalize(aor)) != []
    end
  end

  # ── GenServer ───────────────────────────────────────────────────────────────

  @impl true
  def init(opts) do
    :ets.new(@table, [:named_table, :public, :set, {:read_concurrency, true}])
    :ets.new(@reservations, [:named_table, :public, :set, {:read_concurrency, true}])

    state = %__MODULE__{
      retry_ms: Keyword.get(opts, :retry_ms, @retry_ms),
      sweep_ms: Keyword.get(opts, :sweep_ms, @sweep_ms)
    }

    Process.send_after(self(), :sweep, state.sweep_ms)
    {:ok, state, {:continue, :sync}}
  end

  @impl true
  def handle_continue(:sync, state), do: {:noreply, reconcile(state)}

  @impl true
  def handle_call({:sync_members, aors, external}, _from, state) do
    aors = MapSet.new(aors, &normalize/1)
    external = Map.new(external, fn {aor, domain} -> {normalize(aor), domain} end)
    added = MapSet.difference(aors, state.members)
    removed = MapSet.difference(state.members, aors)

    Enum.each(added, fn aor -> :ets.insert(@table, {aor, new_row(aor, Map.get(external, aor))}) end)

    Enum.each(removed, fn aor ->
      :ets.delete(@table, aor)
      :ets.delete(@reservations, aor)
    end)

    state = %{state | members: aors, external: external, external_index: external_index(external)}

    # a member that stays but changed side (local <-> external) reads its
    # presence on another domain: re-read it from the feeds' current readings
    state =
      Enum.reduce(aors, state, fn aor, st ->
        case :ets.lookup(@table, aor) do
          [{^aor, row}] ->
            if row.external != Map.get(external, aor) do
              st = update_member(st, aor, external: Map.get(external, aor))
              refresh_member(st, aor)
            else
              st
            end

          [] ->
            st
        end
      end)

    # a member of an already-subscribed domain got no push for its arrival: read
    # its state now, from the feeds' current readings
    state = Enum.reduce(added, state, &refresh_member(&2, &1))

    {:reply, :ok, reconcile(state)}
  end

  # login/logout/set_wrapup go through update_member/3 so a real change also
  # notifies the queue service, which pushes the rows of the queues the member
  # belongs to (lot A7).
  def handle_call({:login, aor}, _from, state) do
    case :ets.lookup(@table, aor) do
      [] ->
        {:reply, {:error, :unknown_member}, state}

      [{^aor, _row}] ->
        {:reply, :ok, update_member(state, aor, logged_in: true)}
    end
  end

  def handle_call({:logout, aor}, _from, state) do
    case :ets.lookup(@table, aor) do
      [] ->
        {:reply, :ok, state}

      [{^aor, _row}] ->
        {:reply, :ok, update_member(state, aor, logged_in: false)}
    end
  end

  def handle_call({:set_wrapup, aor, ts}, _from, state) do
    case :ets.lookup(@table, aor) do
      [] ->
        {:reply, :ok, state}

      [{^aor, _row}] ->
        {:reply, :ok, update_member(state, aor, wrapup_until: ts)}
    end
  end

  def handle_call({:set_invalid, aor, reason}, _from, state) do
    case :ets.lookup(@table, aor) do
      [] ->
        {:reply, :ok, state}

      [{^aor, _row}] ->
        {:reply, :ok, update_member(state, aor, invalid: reason)}
    end
  end

  def handle_call({:reserve, aor, owner}, _from, state) do
    case :ets.lookup(@table, aor) do
      [] ->
        {:reply, {:error, :unknown_member}, state}

      [{^aor, row}] ->
        case :ets.insert_new(@reservations, {aor, owner}) do
          true ->
            state =
              if is_pid(owner) do
                %{state | res_mons: Map.put(state.res_mons, Process.monitor(owner), aor)}
              else
                state
              end

            :ets.insert(@table, {aor, %{row | reservation: owner}})
            {:reply, {:ok, owner}, state}

          false ->
            {:reply, {:error, :reserved}, state}
        end
    end
  end

  def handle_call({:release, aor, owner}, _from, state) do
    case :ets.lookup(@reservations, aor) do
      [{^aor, ^owner}] ->
        :ok = clear_reservation(aor)
        {:reply, :ok, demonitor_reservation(state, aor, owner)}

      _other ->
        {:reply, :ok, state}
    end
  end

  # A queue server reserves with the owner `{key, call}`. A server that dies
  # holding calls leaves them behind — it is the only one to release them
  # (invariant 2) — so its successor releases them all, at its start.
  def handle_call({:release_reservations, key}, _from, state) do
    Enum.each(:ets.tab2list(@reservations), fn
      {aor, {^key, _call}} -> :ok = clear_reservation(aor)
      _other -> :ok
    end)

    {:reply, :ok, state}
  end

  # ── the feeds ───────────────────────────────────────────────────────────────

  @impl true
  # The presence panel pushed one presentity: a row carrying the RESOLVED status
  # and activity (a registered user who publishes nothing is open), rebuilt here
  # as a document so the two readings live in SIP.Presence.Doc and nowhere else.
  def handle_info({:kelix_presence, _domain, {:upsert, row}}, state) do
    {:noreply, apply_presence_row(state, row)}
  end

  def handle_info({:kelix_presence, domain, {:remove, user}}, state) do
    {:noreply, apply_presence_gone(state, domain, user)}
  end

  def handle_info({:kelix_dialogs, domain, {:upsert, row}}, state) do
    {:noreply, apply_dialog(state, domain, row)}
  end

  def handle_info({:kelix_dialogs, domain, {:remove, id}}, state) do
    {:noreply, drop_dialog(state, domain, id)}
  end

  # presence restarted: every panel subscription went with it
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{presence_mon: ref} = state) do
    {:noreply, reconcile(%{state | presence_mon: nil, presence_domains: MapSet.new()})}
  end

  # dialog_state restarted: every feed subscription went with it
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{dialog_mon: ref} = state) do
    {:noreply, reconcile(%{state | dialog_mon: nil, dialogs_domains: MapSet.new()})}
  end

  # the process holding a reservation died: the reservation goes with it
  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.res_mons, ref) do
      {nil, _} ->
        {:noreply, state}

      {aor, mons} ->
        :ok = clear_reservation(aor)
        {:noreply, %{state | res_mons: mons}}
    end
  end

  def handle_info(:sweep, state) do
    Process.send_after(self(), :sweep, state.sweep_ms)
    {:noreply, reconcile(state)}
  end

  def handle_info(:retry, state), do: {:noreply, reconcile(%{state | retrying: false})}

  def handle_info(_msg, state), do: {:noreply, state}

  # ── subscribing ─────────────────────────────────────────────────────────────

  # The wanted domains, recomputed from the members: a domain added later is
  # followed, one that stops being served is left. The presence panel is read
  # on the domains the members live on PLUS the queue domains of the external
  # members — that is where their proxy reports them (acd-proxy-exterieur.md) —;
  # the dialog feed stays on the members' own domains: an external agent has no
  # local dialog, its occupancy comes read as the `on-the-phone` activity of
  # the panel row.
  defp reconcile(state) do
    state = state |> ensure_presence_mon() |> ensure_dialog_mon()
    wanted_presence = wanted_presence_domains(state)
    wanted_dialogs = wanted_dialogs_domains(state)

    state =
      Enum.reduce(MapSet.difference(wanted_presence, state.presence_domains), state, fn domain, st ->
        subscribe_presence(st, domain)
      end)

    state =
      Enum.reduce(MapSet.difference(wanted_dialogs, state.dialogs_domains), state, fn domain, st ->
        subscribe_dialogs(st, domain)
      end)

    state = leave_domains(state, MapSet.difference(state.presence_domains, wanted_presence), :presence)

    state =
      leave_domains(state, MapSet.difference(state.dialogs_domains, wanted_dialogs), :dialogs)

    if wanted_presence == state.presence_domains and wanted_dialogs == state.dialogs_domains and
         state.presence_mon != nil and state.dialog_mon != nil do
      state
    else
      schedule_retry(state)
    end
  end

  defp ensure_presence_mon(%{presence_mon: nil} = state) do
    case Process.whereis(Presence) do
      nil -> state
      pid -> %{state | presence_mon: Process.monitor(pid)}
    end
  end

  defp ensure_presence_mon(state), do: state

  defp ensure_dialog_mon(%{dialog_mon: nil} = state) do
    case Process.whereis(DialogState) do
      nil -> state
      pid -> %{state | dialog_mon: Process.monitor(pid)}
    end
  end

  defp ensure_dialog_mon(state), do: state

  defp subscribe_presence(state, domain) do
    case Presence.subscribe_presentities(domain, self()) do
      {:ok, rows} ->
        state = %{state | presence_domains: MapSet.put(state.presence_domains, domain)}
        # a fresh subscription reads a fresh collection: a presence restart lost
        # every publication, so the members of the domain start absent again
        state = reset_presence_domain(state, domain)
        Enum.reduce(rows, state, &apply_presence_row(&2, &1))

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "presence panel of #{domain} not subscribed (#{inspect(reason)}); retried"
        )

        state
    end
  end

  defp subscribe_dialogs(state, domain) do
    case DialogState.subscribe_dialogs(domain, self()) do
      {:ok, %{dialogs: rows}} ->
        state = %{
          state
          | dialogs_domains: MapSet.put(state.dialogs_domains, domain),
            dialog_rows: Map.put(state.dialog_rows, domain, Map.new(rows, &{&1.id, &1}))
        }

        refresh_dialog_members(state, domain)

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "dialog feed of #{domain} not subscribed (#{inspect(reason)}); retried"
        )

        state
    end
  end

  defp reset_presence_domain(state, domain) do
    Enum.reduce(MapSet.to_list(state.members), state, fn aor, st ->
      if reading_domain(st, aor) == domain,
        do: update_member(st, aor, present: false, paused: false, activity: nil),
        else: st
    end)
  end

  defp leave_domains(state, gone, :presence) do
    Enum.reduce(gone, state, fn domain, st ->
      Presence.unsubscribe_presentities(domain, self())
      %{st | presence_domains: MapSet.delete(st.presence_domains, domain)}
    end)
  end

  defp leave_domains(state, gone, :dialogs) do
    Enum.reduce(gone, state, fn domain, st ->
      DialogState.unsubscribe_dialogs(domain, self())

      st = %{st | dialogs_domains: MapSet.delete(st.dialogs_domains, domain)}
      st = %{st | dialog_rows: Map.delete(st.dialog_rows, domain)}
      # the dialogs of a left domain no longer count for its members
      Enum.reduce(MapSet.to_list(st.members), st, fn aor, acc ->
        if nominal_domain(domain_of(aor)) == domain,
          do: update_member(acc, aor, dialogs: %{}),
          else: acc
      end)
    end)
  end

  defp schedule_retry(%{retrying: true} = state), do: state

  defp schedule_retry(state) do
    Process.send_after(self(), :retry, state.retry_ms)
    %{state | retrying: true}
  end

  defp wanted_dialogs_domains(state) do
    state.members
    |> Enum.map(&domain_of/1)
    |> Enum.map(&nominal_domain/1)
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq()
    |> Enum.filter(&served?/1)
    |> MapSet.new()
  end

  defp wanted_presence_domains(state) do
    external =
      state.external
      |> Map.values()
      |> Enum.map(&nominal_domain/1)
      |> Enum.reject(&is_nil/1)

    MapSet.union(wanted_dialogs_domains(state), MapSet.new(external))
  end

  # The domain a member's presence is read on: its own AOR's domain for a local
  # member, the queue's domain for an external one — where its proxy reports it.
  defp reading_domain(state, aor) do
    case Map.get(state.external, aor) do
      nil -> aor |> domain_of() |> nominal_domain()
      queue_domain -> nominal_domain(queue_domain)
    end
  end

  # %{{queue domain, user part} => aor}: at a panel push, the line names the
  # presentity user@queue-domain; this index finds the external member it feeds.
  defp external_index(external) do
    Map.new(external, fn {aor, domain} ->
      {user, _own_domain} = split_aor(aor)
      {{nominal_domain(domain), user}, aor}
    end)
  end

  # ── folding the pushes into the rows ────────────────────────────────────────

  # A panel row: `aor` is the user part, the domain the panel was subscribed on.
  # For a local member the member's aor is user@domain, as before. For an
  # external member the proxy reports the user part on the QUEUE's domain —
  # the row feeds the member whose external domain is this one and whose user
  # part matches (acd-proxy-exterieur.md). The row's status/activity are the
  # resolved ones, as strings — rebuilt as a document, whose two readings
  # decide the member's row. An external member's login is its registration,
  # and the probe's open/closed IS that registration: `logged_in` follows
  # `present` on its row.
  defp apply_presence_row(state, %{domain: domain, aor: user} = row) do
    domain = nominal_domain(domain)

    case Map.get(state.external_index, {domain, user}) do
      nil ->
        aor = normalize("#{user}@#{domain}")

        if MapSet.member?(state.members, aor) do
          doc = row_to_doc(row)

          update_member(state, aor,
            present: SIP.Presence.Doc.available?(doc),
            paused: SIP.Presence.Doc.pause?(doc)
          )
        else
          state
        end

      aor ->
        doc = row_to_doc(row)
        present = SIP.Presence.Doc.available?(doc)

        update_member(state, aor,
          present: present,
          logged_in: present,
          paused: SIP.Presence.Doc.pause?(doc),
          activity: Map.get(row, :activity)
        )
    end
  end

  defp apply_presence_gone(state, domain, user) do
    domain = nominal_domain(domain)

    case Map.get(state.external_index, {domain, user}) do
      nil ->
        aor = normalize("#{user}@#{domain}")

        if MapSet.member?(state.members, aor),
          do: update_member(state, aor, present: false, paused: false),
          else: state

      aor ->
        update_member(state, aor,
          present: false,
          logged_in: false,
          paused: false,
          activity: nil
        )
    end
  end

  defp row_to_doc(%{presentity_uri: uri, status: status, activity: activity}) do
    %SIP.Presence.Doc{
      entity: uri,
      tuples: [%SIP.Presence.Tuple{status: if(status == "open", do: :open, else: :closed)}],
      activity: activity
    }
  end

  defp apply_dialog(state, domain, row) do
    rows = Map.get(state.dialog_rows, domain, %{})

    rows =
      if row.state == :terminated,
        do: Map.delete(rows, row.id),
        else: Map.put(rows, row.id, row)

    state = %{state | dialog_rows: Map.put(state.dialog_rows, domain, rows)}
    refresh_dialog_members(state, domain)
  end

  defp drop_dialog(state, domain, id) do
    rows = Map.get(state.dialog_rows, domain, %{})
    state = %{state | dialog_rows: Map.put(state.dialog_rows, domain, Map.delete(rows, id))}
    refresh_dialog_members(state, domain)
  end

  # Every member of the domain gets the dialog rows it owns, as its `dialogs`.
  defp refresh_dialog_members(state, domain) do
    rows = Map.get(state.dialog_rows, domain, %{})

    Enum.reduce(MapSet.to_list(state.members), state, fn aor, st ->
      if nominal_domain(domain_of(aor)) == domain do
        dialogs =
          rows
          |> Map.values()
          |> Enum.filter(fn r -> normalize(r.aor) == aor and r.state != :terminated end)
          |> Map.new(&{&1.id, &1})

        update_member(st, aor, dialogs: dialogs)
      else
        st
      end
    end)
  end

  # Read the member's current state from the feeds, for one that arrived on an
  # already-subscribed domain (no push will announce it). `presentity/2` answers
  # the resolved row — a registered user who publishes nothing is open. Read on
  # the member's reading domain: its own for a local member, the queue's for an
  # external one. An external member's login is its registration, read off the
  # same row.
  defp refresh_member(state, aor) do
    {user, _own_domain} = split_aor(aor)
    domain = reading_domain(state, aor)
    external? = Map.has_key?(state.external, aor)

    {present, paused, activity} =
      case domain && Presence.presentity(domain, user) do
        %{} = row ->
          doc = row_to_doc(row)

          {SIP.Presence.Doc.available?(doc), SIP.Presence.Doc.pause?(doc),
           Map.get(row, :activity)}

        _no_row ->
          {false, false, nil}
      end

    dialogs =
      state.dialog_rows
      |> Map.get(domain, %{})
      |> Map.values()
      |> Enum.filter(fn r -> normalize(r.aor) == aor and r.state != :terminated end)
      |> Map.new(&{&1.id, &1})

    changes = [present: present, paused: paused, dialogs: dialogs, activity: activity]
    changes = if external?, do: [{:logged_in, present} | changes], else: changes

    update_member(state, aor, changes)
  end

  defp update_member(state, aor, changes) do
    case :ets.lookup(@table, aor) do
      [{^aor, row}] ->
        new_row = Map.merge(row, Map.new(changes))

        # a real change only: the queue service pushes the row of every queue
        # this member belongs to (lot A7), and a no-change update must not flood
        # the subscribers
        if new_row != row do
          :ets.insert(@table, {aor, new_row})
          notify_queue_service(aor)
        end

        state

      [] ->
        state
    end
  end

  # The queue service (`Kelix.Mod.Queue`) folds member changes into the rows it
  # pushes to its subscribers; absent in a bare unit test of this table.
  defp notify_queue_service(aor) do
    case Process.whereis(Kelix.Mod.Queue) do
      nil -> :ok
      pid -> send(pid, {:agent_changed, aor})
    end
  end

  # ── aors and domains ────────────────────────────────────────────────────────

  defp new_row(aor, external_domain) do
    %{
      aor: aor,
      domain: domain_of(aor),
      logged_in: false,
      present: false,
      paused: false,
      dialogs: %{},
      reservation: nil,
      wrapup_until: nil,
      external: external_domain,
      invalid: nil,
      activity: nil
    }
  end

  @doc false
  def normalize(aor) when is_binary(aor) do
    normalized = aor |> String.trim() |> String.downcase() |> String.trim_leading("sip:")

    case split_aor(normalized) do
      {user, domain} when user != "" and is_binary(domain) and domain != "" ->
        "#{user}@#{nominal_domain(domain)}"

      _no_domain ->
        normalized
    end
  end

  @doc """
  Split an AOR into `{user, domain}` — `{aor, nil}` when it has no `@`. The
  one reading shared with the member parser and the service: one way to tell a
  member's user from its domain.
  """
  @spec split_aor(aor) :: {String.t(), String.t() | nil}
  def split_aor(aor) when is_binary(aor) do
    case String.split(aor, "@") do
      [user, domain] -> {user, domain}
      _ -> {aor, nil}
    end
  end

  defp domain_of(aor), do: aor |> split_aor() |> elem(1)

  # The domain's nominal name when the core is up, its own downcased name in a
  # bare unit test; `Kelix.Domains.nominal/1` already answers the latter.
  defp nominal_domain(domain) when is_binary(domain),
    do: String.downcase(Kelix.Domains.nominal(domain))

  defp nominal_domain(_no_domain), do: nil

  # Without the domain table (a bare unit test) every domain counts as served.
  defp served?(domain) when is_binary(domain) do
    case Process.whereis(Kelix.Domains) do
      nil -> true
      _pid -> Enum.any?(Kelix.Domains.current().domains, &(&1.name == domain))
    end
  end

  # The reservation of `aor` goes, and its row stops carrying the owner. Used by
  # the release, the death of a pid owner, and the start of a queue server.
  defp clear_reservation(aor) do
    :ets.delete(@reservations, aor)

    case :ets.lookup(@table, aor) do
      [{^aor, row}] -> :ets.insert(@table, {aor, %{row | reservation: nil}})
      [] -> :ok
    end

    :ok
  end

  defp demonitor_reservation(state, aor, owner) when is_pid(owner) do
    Enum.reduce(state.res_mons, state, fn
      {ref, ^aor}, st ->
        Process.demonitor(ref, [:flush])
        %{st | res_mons: Map.delete(st.res_mons, ref)}

      {_ref, _other}, st ->
        st
    end)
  end

  defp demonitor_reservation(state, _aor, _owner), do: state
end
