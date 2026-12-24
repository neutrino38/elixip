defmodule Kelix.Mod.Queue.Server do
  @moduledoc """
  One queue's process, registered under `{domain, slug}` in
  `Kelix.Mod.Queue.Servers` (design `docs/design/DESIGN-ACD.md`, decision 3):
  the members, the waiting calls and the counters live here, so one queue's
  hunt never waits behind another queue's.

  Lot A4 of `docs/design/acd-plan.md` makes it the queue's
  `SIP.B2bua.TargetProvider`: `next_target/3` keeps the waiting calls from
  their first ask, monitors the calling process, and hands the policy
  (`Kelix.Mod.Queue.Policy`, decision 4) the waiting calls and the available
  agents — the policy answers which call gets which agent, and this process
  only applies the answer: reserve the agent in `Kelix.Mod.Queue.Agents`,
  resolve its AOR through `Kelix.Mod.Registrar.targets_aor/1`, and hand back
  the rung with `ring_timeout:` and the per-attempt `aor:`. `attempt_ended/3`
  releases the reservation and records the outcome — answered starts the
  wrap-up, refused/no-answer parks the agent in the call's `tried` round.

  The queue never holds a leg (invariant 1): it answers questions, the scenario
  acts.
  """

  use GenServer
  require Logger

  alias Kelix.Mod.Queue.{Agents, Definition, Member, Policy}
  alias Kelix.Mod.SipServers

  @registry Kelix.Mod.Queue.Servers

  @sweep_ms 500

  # How many of the last served calls the announcement's estimate averages over
  # (lot A10).
  @duration_window 20

  # state:
  #   key            {domain, slug}
  #   definition     Definition.t()
  #   poll_ms        the {:wait, ms} answered when nobody is available
  #   waiting        %{call => %{caller: pid, from: aor | nil, callid: binary,
  #                             arrived_at: ms, tried: MapSet,
  #                             retry_until: nil | ms,
  #                             offered: nil | aor, offered_at: nil | ms,
  #                             abandoned: bool}}
  #   mons           %{monitor_ref => call} of the calling processes watched
  #   policy_ctx    term — the distribution policy's own state, opaque here:
  #                  init/3 seeds it, choose/4 round-trips it whole, and no
  #                  code outside the policy module reads its fields
  #   last_call_ended  %{aor => ms} — the longest_idle ranking
  #   answered       MapSet of aors that answered a queue call (wrap-up starts
  #                  when their last dialog terminates; the deadline itself is
  #                  the agents table's, posed through Agents.set_wrapup/2)
  #   answered_calls  %{call => %{callid, agent, caller, connected_at,
  #                  arrived_at, wait_s}} of the answered calls whose caller
  #                  process is still alive — the call ends with that process
  #                  (lot Q2 of acd-queuemetric.md: COMPLETEAGENT with the talk
  #                  time is emitted there). `caller` (the From AOR) and
  #                  `arrived_at` feed the live row's `active` list (lot A7):
  #                  the panel shows the call's wait and its talk time.
  #   call_durations  the last @duration_window served calls' lengths, in ms —
  #                  the estimate of the announcements (lot A10), fed at the END
  #                  of the call (lot Q2), where the length is known
  defstruct key: nil,
            definition: nil,
            poll_ms: 1000,
            waiting: %{},
            mons: %{},
            policy_ctx: nil,
            last_call_ended: %{},
            answered: MapSet.new(),
            answered_calls: %{},
            call_durations: []

  def start_link(opts) when is_list(opts) do
    key = Keyword.fetch!(opts, :key)
    GenServer.start_link(__MODULE__, opts, name: {:via, Registry, {@registry, key}})
  end

  def child_spec(opts) when is_list(opts) do
    key = Keyword.fetch!(opts, :key)

    %{
      id: {:queue_server, key},
      start: {__MODULE__, :start_link, [opts]},
      # the service recreates the server on every change; one that crashes is
      # rebuilt by the next sync, not by the supervisor
      restart: :temporary
    }
  end

  defp via(key), do: {:via, Registry, {@registry, key}}

  @doc "The pid of the server of `key = {domain, slug}`, or nil."
  @spec whereis({String.t(), String.t()}) :: pid() | nil
  def whereis(key), do: GenServer.whereis(via(key))

  @doc "The definition the server of `key` currently holds."
  @spec definition({String.t(), String.t()}) :: Definition.t() | {:error, :not_found}
  def definition(key) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, :definition)
    end
  end

  @doc """
  The whole row of the queue — what `show` renders, plus each member's
  live `state`, the `waiting` calls with their `position`, `wait`, `caller`
  (the From AOR) and `offered` agent, and the `active` calls (answered, the
  caller process still alive) with their `caller`, `agent`, `wait` (seconds
  from arrival to the answer) and `talk` (seconds since the answer) — the row
  `subscribe_queues/2` pushes to kelescope (lot A7 of `acd-plan.md`).
  """
  @spec row({String.t(), String.t()}) :: map() | {:error, :not_found}
  def row(key) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, :row)
    end
  end

  @doc false
  def update(key, %Definition{} = definition, poll_ms) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, {:update, definition, poll_ms})
    end
  end

  @doc """
  The check `Kelix.Mod.Queue.peer/2` makes before handing out the peer:
  `:ok` when the queue may take a call now (a member is logged in, or
  `join_empty` is set), `:empty` when no member is logged in and `join_empty`
  is false, `:not_found` when the server is down.
  """
  @spec peer_check({String.t(), String.t()}) :: :ok | :empty | :not_found
  def peer_check(key) do
    case whereis(key) do
      nil -> :not_found
      pid -> GenServer.call(pid, :peer_check)
    end
  end

  @doc """
  `SIP.B2bua.TargetProvider.next_target/3`: the next target for `call`, or
  `{:wait, ms}` while nobody is available, or `:exhausted` when `max_wait`
  is over or no member is logged in and `join_empty` is false. Called from the
  scenario process, whose pid (`from`) is monitored: a scenario that dies
  without reporting frees its place and its reservation.
  """
  @spec next_target({String.t(), String.t()}, reference(), map()) ::
          {:ok, SIP.Uri.t() | [SIP.Uri.t()], keyword()}
          | {:wait, non_neg_integer()}
          | :exhausted
          | {:error, term()}
  def next_target(key, call, req) do
    GenServer.call(via(key), {:next_target, call, req})
  end

  @doc "`SIP.B2bua.TargetProvider.attempt_ended/3`: release the reservation, record the outcome."
  @spec attempt_ended({String.t(), String.t()}, reference(), SIP.B2bua.TargetProvider.outcome()) ::
          :ok
  def attempt_ended(key, call, outcome) do
    GenServer.call(via(key), {:attempt_ended, call, outcome})
  end

  @doc """
  The announcement figures of the call `callid` waiting in the queue `key` (lot
  A10): its 1-based `position` in the waiting list, how many calls `waiting`,
  how long it has `wait`ed (seconds), and the `estimate` — the average length
  of the last served calls, in seconds (`0` when none). `{:error,
  :not_found}` when the call is not waiting (already served or gone).
  """
  @spec announcement({String.t(), String.t()}, String.t()) ::
          {:ok,
           %{
             announce: non_neg_integer,
             position: pos_integer,
             waiting: non_neg_integer,
             wait: non_neg_integer,
             estimate: non_neg_integer
           }}
          | {:error, :not_found}
  def announcement(key, callid) when is_binary(callid) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, {:announcement, callid})
    end
  end

  # ── GenServer ───────────────────────────────────────────────────────────────

  @impl GenServer
  def init(opts) do
    state = %__MODULE__{
      key: Keyword.fetch!(opts, :key),
      definition: Keyword.fetch!(opts, :definition),
      poll_ms: Keyword.get(opts, :poll_ms, 1000)
    }

    # The reservations a previous server of this queue left by dying holding
    # calls: the server that took them is the only one to release them
    # (invariant 2), and this process is not it any more — so it releases them
    # all, at its start.
    Agents.release_reservations(state.key)

    state = seed_policy_ctx(state)

    Process.send_after(self(), :sweep, @sweep_ms)
    {:ok, state}
  end

  # The policy's ctx is opaque to this process: init/3 seeds it from what the
  # server knows — the queue's member AORs and the ctx as it stands (nil at
  # the start, the previous one on an update, so a stateful policy survives a
  # definition change) — and every choose round-trips it whole.
  defp seed_policy_ctx(state) do
    def = state.definition

    ctx =
      Policy.init(def.strategy, %{}, %{
        members: Enum.map(def.members, & &1.aor),
        ctx: state.policy_ctx
      })

    %{state | policy_ctx: ctx}
  end

  @impl GenServer
  def handle_call(:definition, _from, state), do: {:reply, state.definition, state}

  def handle_call(:row, _from, state), do: {:reply, compute_row(state), state}

  # A definition change re-seeds the policy's ctx (the member order is one of
  # the seeds; the ctx as it stands is the other, so the policy's own state —
  # a rotation point, later a SLA window — survives the update).
  def handle_call({:update, %Definition{} = definition, poll_ms}, _from, state) do
    state = %{state | definition: definition, poll_ms: poll_ms}
    {:reply, :ok, seed_policy_ctx(state)}
  end

  def handle_call(:peer_check, _from, state) do
    reply = if any_logged_in?(state.definition) or state.definition.join_empty, do: :ok, else: :empty
    {:reply, reply, state}
  end

  def handle_call({:next_target, call, req}, {caller, _tag}, state) do
    before = state
    now = now_ms()
    state = monitor_caller(state, call, caller)

    state =
      case Map.get(state.waiting, call) do
        nil ->
          w = new_waiting(caller, req, now)
          state = put_in(state.waiting[call], w)

          # lot Q2 (acd-queuemetric.md): the call enters the queue — ENTERQUEUE
          emit_call_event(state, {:enter, %{callid: w.callid, caller: w.from, at: epoch_s()}})

        # a re-poll of a parked call: the search is alive again
        %{abandoned: true} = w ->
          put_in(state.waiting[call], %{w | abandoned: false})

        _ ->
          state
      end

    state = sweep_wrapup(state, now)

    def = state.definition

    with :ok <- max_wait_over?(state, call, now),
         :ok <- join_empty?(def) do
      {reply, new_state} = distribute(state, call, now)
      {:reply, reply, maybe_notify(before, new_state)}
    else
      :exhausted -> {:reply, :exhausted, maybe_notify(before, state)}
    end
  end

  def handle_call({:attempt_ended, call, outcome}, _from, state) do
    new_state = do_attempt_ended(state, call, outcome)
    {:reply, :ok, maybe_notify(state, new_state)}
  end

  # Lot A10: the announcement figures of one waiting call, by its Call-ID —
  # the scenario knows the INVITE's Call-ID, the framework's call reference is
  # internal.
  def handle_call({:announcement, callid}, _from, state) do
    now = now_ms()
    waiting = waiting_sorted(state)

    case Enum.find_index(waiting, fn {_c, w} -> w.callid == callid end) do
      nil ->
        {:reply, {:error, :not_found}, state}

      idx ->
        {_call, w} = Enum.at(waiting, idx)

        {:reply,
         {:ok,
          %{
            announce: state.definition.announce,
            position: idx + 1,
            waiting: map_size(state.waiting),
            wait: div(now - w.arrived_at, 1000),
            estimate: estimate_seconds(state.call_durations)
          }}, state}
    end
  end

  # The estimate of the announcements: the average length of the last served
  # calls, in whole seconds — `0` when none was served yet. Pure, so the unit
  # test does not need a running server.
  @doc false
  @spec estimate_seconds([non_neg_integer]) :: non_neg_integer
  def estimate_seconds([]), do: 0

  def estimate_seconds(durations) when is_list(durations),
    do: div(Enum.sum(durations), length(durations) * 1000)

  @impl GenServer
  def handle_info(:sweep, state) do
    Process.send_after(self(), :sweep, @sweep_ms)
    {:noreply, sweep_wrapup(state, now_ms())}
  end

  # the calling process died: its place and its reservation go with it — and
  # the call ENDS here (lot Q2): an answered call completes, a call still
  # waiting is an abandon
  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.mons, ref) do
      {nil, _} ->
        {:noreply, state}

      {call, mons} ->
        new_state = drop_caller(%{state | mons: mons}, call)
        {:noreply, maybe_notify(state, new_state)}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  # ── next_target ─────────────────────────────────────────────────────────────

  defp max_wait_over?(state, call, now) do
    def = state.definition

    if def.max_wait > 0 and is_map_key(state.waiting, call) do
      waited = now - state.waiting[call].arrived_at

      if waited >= def.max_wait * 1000, do: :exhausted, else: :ok
    else
      :ok
    end
  end

  # Whether one member is logged in — the shared condition of `peer_check` and
  # `join_empty?`: a queue nobody logged in to only takes a caller when
  # `join_empty` is set.
  defp any_logged_in?(def) do
    Enum.any?(def.members, fn m -> match?(%{logged_in: true}, Agents.member(m.aor)) end)
  end

  defp join_empty?(def) do
    if any_logged_in?(def) or def.join_empty, do: :ok, else: :exhausted
  end

  # Ask the policy which call gets which agent, and apply the answer for THIS
  # call only: the other pairs are taken when their own call polls again.
  defp distribute(state, call, now) do
    # retry bookkeeping: a parked round restarts when retry is over
    state =
      update_in(state.waiting, fn waiting ->
        Map.new(waiting, fn
          {id, w} when is_integer(w.retry_until) and now >= w.retry_until ->
            {id, %{w | tried: MapSet.new(), retry_until: nil}}

          other ->
            other
        end)
      end)

    offer(state, call, available_agents(state), waiting_calls(state, now), now)
  end

  # The policy is asked globally — every waiting call, every available agent —
  # and its answer is applied for THIS call only: its own pair is served, or
  # the call is parked for retry when its round is complete. The other pairs
  # are taken when their own call polls again (lot 2 of the plan makes the
  # application atomic). The ctx comes back whole: this process stores it
  # without reading its fields.
  defp offer(state, call, agents, calls, now) do
    {pairs, ctx} = Policy.choose(state.definition.strategy, calls, agents, state.policy_ctx)
    state = %{state | policy_ctx: ctx}

    case Enum.find(pairs, fn {id, _aor} -> id == call end) do
      nil ->
        state = park_if_round_complete(state, call, agents, now)
        {{:wait, state.poll_ms}, state}

      {^call, aor} ->
        serve(state, call, aor, agents, calls, now)
    end
  end

  # The available agents, in member order: logged in, present, not paused, no
  # live dialog, not reserved, out of wrap-up — and not autopaused (lot A9):
  # the queue's own pause flag excludes the agent until it is lifted. An
  # `invalid` external member (its proxy does not match, acd-proxy-exterieur.md)
  # is not available either: the fold says `:invalid` before anything else. An
  # external member on the phone is not available either (below): its dialogs
  # are always empty, its occupancy is the panel activity.
  defp available_agents(state) do
    def = state.definition
    now = now_ms()

    for member <- def.members,
        row = Agents.member(member.aor),
        row != nil,
        available?(member, row, now),
        do: %{aor: member.aor, last_call_ended_at: Map.get(state.last_call_ended, member.aor)}
  end

  @doc """
  Whether a member can take a call now — the availability fold of
  `available_agents/1`, public so the queue service states the queue's own
  presence from the same reading (a queue is `open` while one member answers
  this): logged in, present, not paused, no live dialog, not reserved, not on
  the phone (an external member's occupancy is its panel activity), out of
  wrap-up, not autopaused, and not an `invalid` external member.
  """
  @spec available?(Member.t(), map(), integer()) :: boolean()
  def available?(%Member{} = member, row, now) when is_map(row) and is_integer(now) do
    not member.autopaused and is_nil(row.invalid) and row.logged_in and row.present and
      not row.paused and row.dialogs == %{} and row.reservation == nil and
      not on_phone?(row) and not wrapup_active?(row, now)
  end

  # An external member's occupancy is not in its dialogs — always empty for
  # it, the leg carries `aor: nil` — but in the `on-the-phone` activity its
  # proxy reports on the queue's domain (acd-proxy-exterieur.md), the same
  # reading the agents table's fold uses. Without this check an external agent
  # on the phone would be offered a second call once the answer released its
  # reservation (the framework reports `{:answered, uri}` live since 1.10.2-2).
  defp on_phone?(%{external: external, activity: activity}) when not is_nil(external),
    do: Agents.on_the_phone?(activity)

  defp on_phone?(_row), do: false

  # The wrap-up deadline is the agents table's — the single source, so a server
  # that restarts empty keeps no second copy to diverge from the row whose
  # fold (`Agents.state/1`) says `:wrapup`.
  defp wrapup_active?(%{wrapup_until: until}, now) when is_integer(until), do: now < until
  defp wrapup_active?(_row, _now), do: false

  # The calls the policy may serve now, in arrival order: a call being rung
  # (`offered` set) or parked for `retry` is not in the running.
  defp waiting_calls(state, now) do
    state.waiting
    |> Enum.filter(fn {_id, w} ->
      w.offered == nil and not w.abandoned and (is_nil(w.retry_until) or now >= w.retry_until)
    end)
    |> Enum.map(fn {id, w} -> %{id: id, tried: w.tried} end)
    |> Enum.sort_by(fn c -> {state.waiting[c.id].arrived_at, c.id} end)
  end

  # All the available agents are in the call's tried list: the round is
  # complete — clear it and park the call for `retry` seconds.
  defp park_if_round_complete(state, call, agents, now) do
    case Map.get(state.waiting, call) do
      %{tried: tried} = w when agents != [] ->
        if Enum.all?(agents, &MapSet.member?(tried, &1.aor)) do
          put_in(state.waiting[call], %{
            w
            | tried: MapSet.new(),
              retry_until: now + state.definition.retry * 1000
          })
        else
          state
        end

      _ ->
        state
    end
  end

  # Reserve the agent and resolve its AOR into a rung. The reservation's owner
  # is `{queue key, call}` — the key lets the agents table release what a
  # server that died holding calls left behind (see `init/1`).
  defp serve(state, call, aor, agents, calls, now) do
    owner = {state.key, call}

    case Agents.reserve(aor, owner) do
      {:ok, ^owner} ->
        case target_for(state, aor) do
          {:ok, rung, leg_opts} ->
            def = state.definition

            state = put_in(state.waiting[call].offered, aor)
            state = put_in(state.waiting[call].offered_at, now)

            # lot Q2: the offer — materialised by its outcome lines
            # (RINGNOANSWER / CONNECT), no line of its own
            state =
              emit_call_event(state, {:offer, %{
                callid: state.waiting[call].callid,
                agent: aor,
                at: epoch_s()
              }})

            {{:ok, rung, [ring_timeout: def.ring_timeout * 1000] ++ leg_opts}, state}

          :skip ->
            Agents.release(aor, owner)
            retry_serve(state, call, aor, agents, calls, now)

          :unavailable ->
            Agents.release(aor, owner)
            {{:wait, state.poll_ms}, state}
        end

      {:error, :reserved} ->
        retry_serve(state, call, aor, agents, calls, now)

      {:error, _} ->
        {{:wait, state.poll_ms}, state}
    end
  end

  # The rung of one agent. A local one is resolved through the registrar, as
  # before. An external one (acd-proxy-exterieur.md) is called through its
  # proxy: the R-URI stays the agent's AOR, the destination is stamped on the
  # proxy, `ext_proxy2` is the fallback, and the leg carries `aor: nil` — no
  # double count, the occupancy is read from the proxy's dialog report. When
  # neither proxy answers, the agent is skipped for this call, as a local one
  # without a live binding.
  #
  # The member's `webrtc` flag is stamped on the attempt either way: it is data
  # about the member, which the framework reads to clamp the offer ladder for
  # THIS target only (§7.5, `SIP.B2bua.Profile.attempt_ladder/2`) — a member
  # with `webrtc: false` is offered plain SIP/RTP straight away when the call
  # relays media through a media server, instead of being offered WebRTC first
  # and falling back on a 488. Stamping it unconditionally is safe: it is
  # inert when no offer is generated (a signalling relay), and each target is
  # clamped by its own flag against the peer's base profile.
  defp target_for(state, aor) do
    case Enum.find(state.definition.members, &(&1.aor == aor)) do
      %Member{} = member ->
        result =
          if Member.external?(member),
            do: external_target(state, member),
            else: local_target(state, aor)

        stamp_capability(result, member)

      nil ->
        local_target(state, aor)
    end
  end

  defp stamp_capability({:ok, rung, leg_opts}, %Member{} = member),
    do: {:ok, rung, leg_opts ++ [webrtc: member.webrtc]}

  defp stamp_capability(other, _member), do: other

  defp local_target(state, aor) do
    case Kelix.Mod.Registrar.targets_aor(aor) do
      {:ok, peer} ->
        {:ok, hd(peer.uris), [aor: peer.aor]}

      :notfound ->
        Logger.info(
          module: __MODULE__,
          message:
            "queue #{inspect(state.key)}: #{aor} has no live binding; skipped for this call"
        )

        :skip

      :no_aor ->
        :skip

      :unavailable ->
        :unavailable
    end
  end

  defp external_target(state, %Member{} = member) do
    domain = elem(state.key, 0)
    {_user, aor_domain} = Agents.split_aor(member.aor)

    slugs = Enum.reject([member.ext_proxy1, member.ext_proxy2], &is_nil/1)

    Enum.find_value(slugs, :skip, fn slug ->
      # a proxy that does not cover the AOR's domain is not a target for it:
      # the INVITE would go to a proxy that does not serve the domain
      if SipServers.proxy_covers?(domain, slug, aor_domain) do
        case SipServers.proxy_target(domain, slug, member.aor) do
          {:ok, %SIP.Uri{} = target} ->
            {:ok, target, [aor: nil]}

          {:error, reason} ->
            Logger.info(
              module: __MODULE__,
              message:
                "queue #{inspect(state.key)}: #{member.aor} unreachable through proxy " <>
                  "#{slug} (#{inspect(reason)}); trying the next proxy"
            )

            nil
        end
      else
        nil
      end
    end)
  end

  # A reservation lost to a race, or an AOR with no live binding any more: the
  # agent is parked in this call's tried list and the policy is asked again
  # without it — bounded by the number of agents.
  defp retry_serve(state, call, aor, agents, calls, now) do
    state = update_in(state.waiting[call].tried, &MapSet.put(&1, aor))
    offer(state, call, Enum.reject(agents, &(&1.aor == aor)), calls, now)
  end

  # ── attempt_ended ───────────────────────────────────────────────────────────

  # The data of the attempt in flight, captured BEFORE the outcome mutates the
  # entry: the agent offered, when the offer was made, the call's Call-ID, its
  # arrival and its caller (the From AOR) — what the outcome lines of lot Q2
  # need, and what the live row's `active` list shows once the call is answered.
  defp attempt_data(state, call) do
    case Map.get(state.waiting, call) do
      %{offered: aor, offered_at: offered_at, callid: callid, arrived_at: arrived_at, from: from}
      when is_binary(aor) and is_integer(offered_at) ->
        %{agent: aor, callid: callid, offered_at: offered_at, arrived_at: arrived_at, from: from}

      _ ->
        nil
    end
  end

  # Lot A9: an agent who lets a call ring out is paused when the queue asks for
  # it. §4 point 1, decided: the ring timeout only — a 486 or a 603 is an
  # answer and does not pause, so {:rejected, _, _} stays on ended_unanswered.
  # The flag is the queue's, kept in the state file: the service owns the
  # definition, so it is the one told, and it persists and re-syncs this server.
  # Lot Q2: the ring-out is exported as RINGNOANSWER.
  defp do_attempt_ended(state, call, {:no_answer, _uri}) do
    data = attempt_data(state, call)
    offered = offered_of(state, call)
    state = ended_unanswered(state, call)

    # lot Q2: the ring-out is exported as RINGNOANSWER — before the autopause
    # message below, so the lines reach QueueMetrics in the order things
    # happened: the ring-out, then the pause
    state =
      if data do
        emit_call_event(state, {:ring_no_answer, %{
          callid: data.callid,
          agent: data.agent,
          at: epoch_s(),
          ring_s: div(now_ms() - data.offered_at, 1000)
        }})
      else
        state
      end

    if state.definition.autopause and is_binary(offered) do
      if pid = Process.whereis(Kelix.Mod.Queue), do: send(pid, {:autopause, state.key, offered})
    end

    state
  end

  # Lot Q2: the answer is exported as CONNECT (wait time, ring time), and the
  # call is remembered in `answered_calls` until its caller process dies — the
  # call ends there, and COMPLETEAGENT with the talk time is emitted then. The
  # served-call estimate (lot A10) and the longest_idle ranking are fed at the
  # END of the call, where the length is known — not here, where only the ring
  # time would be. The caller AOR and the arrival time travel with the entry:
  # the live row's `active` list (lot A7) shows the answered call with its wait
  # and its talk time while it lasts.
  defp do_attempt_ended(state, call, {:answered, _uri}) do
    case attempt_data(state, call) do
      nil ->
        drop_call(state, call)

      data ->
        :ok = Agents.release(data.agent, {state.key, call})
        now = now_ms()

        state =
          emit_call_event(state, {:connected, %{
            callid: data.callid,
            agent: data.agent,
            at: epoch_s(),
            wait_s: div(data.offered_at - data.arrived_at, 1000),
            ring_s: div(now - data.offered_at, 1000)
          }})

        state = drop_call(state, call)

        answered_calls =
          Map.put(state.answered_calls, call, %{
            callid: data.callid,
            agent: data.agent,
            caller: data.from,
            connected_at: now,
            arrived_at: data.arrived_at,
            wait_s: div(data.offered_at - data.arrived_at, 1000)
          })

        %{state | answered_calls: answered_calls, answered: MapSet.put(state.answered, data.agent)}
    end
  end

  # Lot Q2: a refusal is exported as RINGNOANSWER with its code.
  defp do_attempt_ended(state, call, {:rejected, _uri, code}) do
    data = attempt_data(state, call)
    state = ended_unanswered(state, call)

    if data do
      emit_call_event(state, {:ring_rejected, %{
        callid: data.callid,
        agent: data.agent,
        at: epoch_s(),
        code: code,
        ring_s: div(now_ms() - data.offered_at, 1000)
      }})
    else
      state
    end
  end

  # `:abandoned` while an attempt was in flight (offered set): the caller gave up
  # — release the reservation and the place, and export the ABANDON (lot Q2).
  # `:abandoned` while parked (no attempt in flight) is what a RE-POLL reports —
  # the framework has no leg to report as `{:no_answer, uri}` when a hunt parked
  # on `{:wait, ms}` is asked again — so the call keeps its place (arrival order,
  # max_wait, tried round); a real abandon is then the caller process's DOWN,
  # which drops the call.
  defp do_attempt_ended(state, call, :abandoned) do
    case Map.get(state.waiting, call) do
      %{offered: aor} when is_binary(aor) ->
        data = attempt_data(state, call)
        state = drop_call(state, call)

        if data do
          emit_call_event(state, {:abandoned, %{
            callid: data.callid,
            agent: data.agent,
            at: epoch_s(),
            wait_s: div(now_ms() - data.arrived_at, 1000),
            position: nil
          }})
        else
          state
        end

      %{} = w ->
        put_in(state.waiting[call], %{w | abandoned: true})

      nil ->
        state
    end
  end

  # Refused or rang out: the reservation goes, the agent joins the call's tried
  # round, and the call keeps its place — it will poll again.
  defp ended_unanswered(state, call) do
    case Map.get(state.waiting, call) do
      %{offered: aor} = w when is_binary(aor) ->
        :ok = Agents.release(aor, {state.key, call})
        put_in(state.waiting[call], %{w | offered: nil, tried: MapSet.put(w.tried, aor)})

      _ ->
        state
    end
  end

  # The agent the call was last offered to, nil when the call left the waiting
  # list first (its caller's DOWN won the race with the outcome) — a reading
  # that must not raise on that race.
  defp offered_of(state, call) do
    case Map.get(state.waiting, call) do
      %{offered: aor} when is_binary(aor) -> aor
      _other -> nil
    end
  end

  # Release the reservation the call holds (if any) and forget the call.
  defp drop_call(state, call) do
      case Map.get(state.waiting, call) do
        %{offered: aor} when is_binary(aor) ->
          :ok = Agents.release(aor, {state.key, call})
          %{state | waiting: Map.delete(state.waiting, call)}

        _ ->
          %{state | waiting: Map.delete(state.waiting, call)}
      end
    end

  # The calling process died: the call ENDS here (lot Q2 of
  # acd-queuemetric.md). An answered call completes — COMPLETEAGENT with the
  # talk time, and the served-call estimate (lot A10) and the longest_idle
  # ranking fed at the end, where the length is known. A call still waiting is
  # an abandon: the caller gave up, or max_wait / join_empty answered it, or
  # the scenario was torn down — the server cannot tell those apart, and
  # queue_log reads them all as ABANDON. Who hung up first is not known here
  # either: COMPLETEAGENT is emitted, the limitation is documented.
  defp drop_caller(state, call) do
    case Map.pop(state.answered_calls, call) do
      {nil, _answered_calls} ->
        case Map.get(state.waiting, call) do
          nil ->
            state

          w ->
            state = drop_call(state, call)

            emit_call_event(state, {:abandoned, %{
              callid: w.callid,
              agent: w.offered,
              at: epoch_s(),
              wait_s: div(now_ms() - w.arrived_at, 1000),
              position: nil
            }})
        end

      {answered, answered_calls} ->
        state = %{state | answered_calls: answered_calls}
        now = now_ms()
        talk_s = div(now - answered.connected_at, 1000)

        state =
          emit_call_event(state, {:completed, %{
            callid: answered.callid,
            agent: answered.agent,
            at: epoch_s(),
            wait_s: answered.wait_s,
            talk_s: talk_s,
            by: :agent
          }})

        durations = [talk_s * 1000 | state.call_durations] |> Enum.take(@duration_window)

        %{state
          | call_durations: durations,
            last_call_ended: Map.put(state.last_call_ended, answered.agent, now)}
    end
  end

  # ── wrap-up ─────────────────────────────────────────────────────────────────

  # The wrap-up of an agent who answered a queue call starts when its last
  # dialog terminates (design §4): the agents table holds the dialogs, so the
  # row going empty is the signal. The deadline lives in the agents table (the
  # single source — see `wrapup_active?/2`), and one that passed is cleared
  # here so the row keeps no stale fact.
  defp sweep_wrapup(state, now) do
    state =
      Enum.reduce(state.answered, state, fn aor, st ->
        row = Agents.member(aor)

        if row != nil and row.dialogs == %{} do
          st = %{st | answered: MapSet.delete(st.answered, aor)}

          if st.definition.wrapup > 0 do
            :ok = Agents.set_wrapup(aor, now + st.definition.wrapup * 1000)
            st
          else
            st
          end
        else
          st
        end
      end)

    for member <- state.definition.members,
        row = Agents.member(member.aor),
        row != nil,
        is_integer(row.wrapup_until),
        row.wrapup_until <= now do
      :ok = Agents.set_wrapup(member.aor, nil)
    end

    state
  end

  # ── the row kelescope reads (lot A7) ────────────────────────────────────────

  @doc """
  The members as the live view reads them (lot A7): the flags of the state
  file — including the `ext_proxy1` / `ext_proxy2` slugs of an external agent
  (acd-proxy-exterieur.md) and the `webrtc` capability flag — and each member's
  live `state`, which an invalid external member renders as `:invalid` before
  the autopause override (lot A9). The service answers the same rows when a
  queue's server is down (`base_row`), so a pushed row never changes shape.
  """
  @spec member_rows([Kelix.Mod.Queue.Member.t()]) :: [map()]
  def member_rows(members) do
    for %Kelix.Mod.Queue.Member{} = m <- members do
      folded = Agents.state(m.aor)

      %{
        aor: m.aor,
        autopaused: m.autopaused,
        autologin: m.autologin,
        ext_proxy1: m.ext_proxy1,
        ext_proxy2: m.ext_proxy2,
        webrtc: m.webrtc,
        state: if(folded == :invalid, do: :invalid, else: if(m.autopaused, do: :paused, else: folded))
      }
    end
  end

  # The waiting calls in arrival order — the announcements' positions and the
  # pushed row's `waiting` are the same reading.
  defp waiting_sorted(state) do
    Enum.sort_by(state.waiting, fn {_call, w} -> w.arrived_at end)
  end

  # The whole row, as `show` renders it plus the live state of each member,
  # the waiting calls in arrival order with their position, wait, caller
  # (the From AOR) and offered agent (the AOR being rung, `nil` while parked),
  # and the active calls — answered, their caller process still alive — in
  # answer order with their caller, agent, wait (seconds from arrival to the
  # answer, fixed) and talk (seconds since the answer, live). A row is pushed
  # whole, never a diff.
  defp compute_row(state) do
    now = now_ms()
    def = state.definition
    members = member_rows(def.members)

    waiting =
      state
      |> waiting_sorted()
      |> Enum.with_index(1)
      |> Enum.map(fn {{_call, w}, position} ->
        %{
          position: position,
          wait: div(now - w.arrived_at, 1000),
          caller: w.from,
          offered: w.offered
        }
      end)

    active =
      state.answered_calls
      |> Enum.sort_by(fn {_call, a} -> a.connected_at end)
      |> Enum.map(fn {_call, a} ->
        %{
          caller: a.caller,
          agent: a.agent,
          wait: div(a.connected_at - a.arrived_at, 1000),
          talk: div(now - a.connected_at, 1000)
        }
      end)

    def
    |> Definition.public()
    |> Map.merge(%{members: members, waiting: waiting, active: active})
  end

  # Tell the queue service this queue's row changed (a call entered, was
  # answered or left), so it pushes the row to the `subscribe_queues/2`
  # subscribers — but only when the waiting list or the active calls actually
  # changed, not on every poll of a parked call.
  defp maybe_notify(old, new) do
    if old.waiting != new.waiting or old.answered_calls != new.answered_calls,
      do: notify_service(new.key)

    new
  end

  defp notify_service(key) do
    case Process.whereis(Kelix.Mod.Queue) do
      nil -> :ok
      pid -> send(pid, {:queue_changed, key})
    end
  end

  # ── the export events (lot Q2 of acd-queuemetric.md) ────────────────────────

  # One call-lifecycle event to the queue service, which forwards it to the
  # export subscribers as `{:kelix_queue_call, key, event}`. A plain `send` —
  # the export must never slow the distribution (invariant 1) — and a no-op
  # when the service is not running (a bare unit test of this server).
  defp emit_call_event(state, event) do
    case Process.whereis(Kelix.Mod.Queue) do
      nil -> :ok
      pid -> send(pid, {:queue_call_event, state.key, event})
    end

    state
  end

  # Wall-clock seconds for the queue_log line's epoch field — the monotonic
  # clock the server computes its durations on cannot be converted to it.
  defp epoch_s, do: System.system_time(:second)

  # ── monitoring ──────────────────────────────────────────────────────────────

  # A call's waiting entry, at its first ask: the caller to watch, the order it
  # arrived in, the round of agents it has tried, and its live offer state.
  defp new_waiting(caller, req, now) do
    %{
      caller: caller,
      from: SIP.Msg.Ops.address_of_record(req, :from),
      callid: Map.get(req, :callid),
      arrived_at: now,
      tried: MapSet.new(),
      retry_until: nil,
      offered: nil,
      offered_at: nil,
      abandoned: false
    }
  end

  defp monitor_caller(state, call, caller) do
    case Enum.find(state.mons, fn {_ref, c} -> c == call end) do
      {ref, ^call} ->
        # already watched; make sure the pid matches (a reused reference is not
        # expected, but a stale monitor on a dead pid would leak)
        if Process.alive?(caller), do: state, else: %{state | mons: Map.delete(state.mons, ref)}

      nil ->
        ref = Process.monitor(caller)
        %{state | mons: Map.put(state.mons, ref, call)}
    end
  end

  defp now_ms, do: System.monotonic_time(:millisecond)
end
