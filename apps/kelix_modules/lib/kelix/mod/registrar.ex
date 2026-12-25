defmodule Kelix.Mod.Registrar.Contact do
  @moduledoc "One stored contact binding for an AOR (design §6.1)."

  @type t :: %__MODULE__{
          contact: SIP.Uri.t(),
          received: {String.t() | nil, tuple, non_neg_integer} | nil,
          flow_pid: pid | nil,
          flow_module: module | nil,
          dialog_pid: pid | nil,
          instance: String.t() | nil,
          reg_id: String.t() | nil,
          methods: String.t() | nil,
          user_agent: String.t() | nil,
          callid: String.t() | nil,
          cseq: non_neg_integer | nil,
          info: term,
          expires_at: DateTime.t()
        }

  # `flow_pid` + `flow_module` are the connection the REGISTER came in on (§6.3):
  # the pid alone is not enough to send over it — `SIP.Transport.Selector` needs to
  # know *which* transport it is (`transport_str`/`is_reliable`), and an inbound
  # request stamps its R-URI with both while the stored Contact URI carries neither.
  # `instance` + `reg_id` are the RFC 5626 (outbound) identity of the registering
  # device, `methods` its RFC 3840 callee capabilities. Kept because they say things
  # the contact URI cannot: which physical device this is (across an address change),
  # and which methods it is willing to receive. `user_agent`, `callid` and `cseq`
  # are the REGISTER's own: the software behind the binding, and the registration
  # dialog a refresh continues (same Call-ID, higher CSeq — RFC 3261 §10.2).
  defstruct contact: nil,
            received: nil,
            flow_pid: nil,
            flow_module: nil,
            dialog_pid: nil,
            instance: nil,
            reg_id: nil,
            methods: nil,
            user_agent: nil,
            callid: nil,
            cseq: nil,
            info: nil,
            expires_at: nil
end

defmodule Kelix.Mod.Registrar do
  @moduledoc """
  The usrloc / location service (design §6): stores AORs and their contacts, with
  **strong per-domain separation** — one ETS table per domain plus a
  `%{domain => tid}` index (§6.1, decided 2026-07-26). AOR = the `To` user-part
  (RFC 3261).

  Facade (imported by the registrar script):
    * `save/2`   — register/unregister from a REGISTER; says whether the AOR is left
      `:registered` or `:unregistered` and hands back the granted contacts/expires
      (it does **not** compose the SIP response — the script does, via
      SIP.Session.Registrar helpers, §11.1);
    * `save_authorized/3` — the authenticated scenario form: saves only when the
      REGISTER's full AOR matches the AOR authorized by the authentication verdict;
    * `lookup/1` — rewrite a request to reach the registered UA(s);
    * `subscribe_register_event/2` / `unsubscribe_register_event/2`;
    * `subscribe_domain_counters/1` / `unsubscribe_domain_counters/1` — the
      registrations half of `Kelix.Control.subscribe_domain_counters/1`: every
      AOR change on any domain pushes that domain's live count, `{:kelix_domain_counter, domain, :registrations,
      count}`, rather than the caller polling `all/1`;
    * `subscribe_registrations/2` / `unsubscribe_registrations/2` — same idea, one
      domain at a time and the full AOR detail rather than a count (kelescope's
      live registrations panel).

  Delivered as a loadable `Kelix.Module` (P5): `validate_config/1`, `child_spec/2`
  and `describe/0` below; the facades route through `Kelix.Module.safe_call/3` so
  a down store never blocks nor crashes the scenario instance. Hooking the dialogue
  layer for expiry / connected-transport drop is §6.4/P3c; for now expiry is
  time-checked on read.
  """
  use GenServer
  @behaviour Kelix.Module
  require Logger

  alias Kelix.Mod.Registrar.Contact

  @default_expires 3600
  @min_expires 60
  @default_max_contacts 10
  @sweep_ms 30_000

  # state:
  #   tables       %{domain => :ets.tid}          per-domain AOR store (aor => [Contact])
  #   subs         %{"aor@domain" => MapSet(pid)} register-event subscribers
  #   mons         %{monitor_ref => {domain, aor, dialog_pid}}  connected-flow monitors
  #   count_subs   MapSet(pid) subscribed via `subscribe_domain_counters/1`
  #   count_mons   monitor_ref => subscriber pid, dropped on death without an
  #                explicit `unsubscribe_domain_counters/1`
  #   detail_subs  %{domain => MapSet(pid)} subscribed via `subscribe_registrations/2`
  #   detail_mons  monitor_ref => {domain, pid}, dropped on death without an
  #                explicit `unsubscribe_registrations/2`
  defstruct tables: %{},
            subs: %{},
            mons: %{},
            count_subs: MapSet.new(),
            count_mons: %{},
            detail_subs: %{},
            detail_mons: %{},
            max_contacts: @default_max_contacts,
            min_expires: @min_expires,
            default_expires: @default_expires,
            sweep_ms: @sweep_ms

  # ── API ──────────────────────────────────────────────────────────────────────

  def start_link(opts \\ []), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  # ── Kelix.Module behaviour ───────────────────────────────────────────────────

  @impl Kelix.Module
  def child_spec(_name, config) do
    opts =
      [
        max_contacts_per_aor: config["max_contacts_per_aor"],
        min_expires: config["min_expires"],
        default_expires: config["default_expires"]
      ]
      |> Enum.reject(fn {_k, v} -> is_nil(v) end)

    %{id: __MODULE__, start: {__MODULE__, :start_link, [opts]}}
  end

  # Every key a [module.registrar] block may carry. `module` is the generic
  # module-resolution key handled by Kelix.ModuleSupervisor.
  @config_keys ~w(module max_contacts_per_aor min_expires default_expires call_timeout_ms)

  @impl Kelix.Module
  def validate_config(config) when is_map(config) do
    with :ok <- reject_unknown_keys(config),
         :ok <- pos_int_ok(config, "max_contacts_per_aor"),
         :ok <- pos_int_ok(config, "min_expires"),
         :ok <- pos_int_ok(config, "default_expires"),
         :ok <- pos_int_ok(config, "call_timeout_ms") do
      :ok
    end
  end

  def validate_config(_), do: {:error, "block must be a table"}

  @impl Kelix.Module
  def describe(),
    do: %{
      version: "1.2",
      exports: [
        save: 2,
        save: 4,
        save_authorized: 3,
        lookup: 1,
        targets: 2,
        targets_aor: 1,
        subscribe_register_event: 2,
        unsubscribe_register_event: 2,
        subscribe_domain_counters: 1,
        unsubscribe_domain_counters: 1,
        subscribe_registrations: 2,
        unsubscribe_registrations: 2,
        registered?: 2,
        registered?: 3,
        devices: 2,
        devices: 3,
        remaining_ms: 1,
        remaining_ms: 2
      ]
    }

  defp pos_int_ok(config, key) do
    case Map.get(config, key) do
      nil -> :ok
      v when is_integer(v) and v > 0 -> :ok
      _ -> {:error, "#{key} must be a positive integer"}
    end
  end

  # Fail fast on a typo instead of silently running on the default.
  defp reject_unknown_keys(config) do
    case Map.keys(config) -- @config_keys do
      [] -> :ok
      extra -> {:error, "unknown key(s): #{Enum.join(Enum.sort(extra), ", ")}"}
    end
  end

  @doc """
  Register/unregister the contacts of a REGISTER `req`.

  Three calling forms:

    * `save_authorized(sip_ctx, req, authorized_aor)` — the authenticated scenario
      form. The REGISTER's full AOR must match the AOR authorized by AuthDb;
      production registrar scripts use this form.
    * `save(sip_ctx, req)` — the legacy scenario form for callers that already
      performed their own authorization. The served domain and the backing dialog
      are read off the scenario context (`domain`, injected by `Kelix.Router`;
      `dialogpid`, set when the instance was spawned).
    * `save(req, domain, dialog_pid, info)` — the programmatic form, for callers
      with no scenario context (tests, seeding the store).

  `dialog_pid` is stored per contact and used later for teardown; `info` is
  arbitrary scenario data.

  A binding belongs to one session at a time: re-registering a contact that another
  dialog owns hands it over, and that dialog is terminated
  (`{:dialog_terminated, _, :superseded}` → its instance ends). Nothing for the
  script to do — but it is why saving can end a session other than its own.

  The verdict says **what happened to the AOR**, not merely that the store
  accepted the request, because the two demand different things of the script: a
  registration is answered and then waited on for its refresh, an
  un-registration is answered and the session is over. The script that has to
  re-derive it from `granted.expires == 0` gets it wrong on the request that
  drops one of two bindings — that one still leaves the AOR registered.

    * `{:registered, granted}`   — the AOR has live bindings;
    * `{:unregistered, granted}` — its last binding is gone (`Expires: 0`, or the
      `Contact: *` wildcard); `granted.contacts` is empty and `granted.expires` 0;
    * `{:error, {code, reason}}` — 400 (no Contact / bad wildcard), 423 (too
      brief), 403 (too many contacts);
    * `{:error, :down | :timeout}` — the store could not answer (§8.2).

  `granted` is `%{aor, contacts, expires}`: ALL the AOR's current bindings, each
  stamped with its own remaining lifetime — what `SIP.Session.Registrar.accept_registration/3`
  puts in the 200 OK (RFC 3261 §10.3 step 8). It does not build the response; the
  script does (§11.1).
  """
  @spec save(%SIP.Context{} | map, map | String.t(), pid | nil, term) ::
          {:registered, map}
          | {:unregistered, map}
          | {:error, {integer, String.t()}}
          | {:error, :down | :timeout}
  def save(ctx_or_req, req_or_domain, dialog_pid \\ nil, info \\ nil)

  def save(sip_ctx = %SIP.Context{}, req, _dialog_pid, info) when is_map(req),
    do: save(req, sip_ctx.domain, sip_ctx.dialogpid, info)

  def save(req, domain, dialog_pid, info) when is_map(req) do
    # The store is a module, not the SIP peer: `:db` is the monitor's category for
    # "this instance went and asked something of a backend", which is what makes
    # `kelictl monitor` show a registrar instance doing its work rather than
    # sitting idle between the REGISTER and the 200.
    SIP.Scenario.Monitor.note_command(:db, "registrar_save")
    Kelix.Module.safe_call(__MODULE__, {:save, req, domain, dialog_pid, info})
  end

  @doc """
  Authenticated scenario form of `save/2`: save only when the REGISTER's `To`
  matches `authorized_aor` and both domains match `sip_ctx.domain` (aliases fold
  to the nominal domain). The authentication verdict supplies that AOR; under the
  default strict REGISTER policy it is the identity proven by the digest.

  A mismatch answers `{:error, {403, "Forbidden"}}` before any binding is changed.
  The legacy `save` forms remain available to programmatic callers that already
  performed their own authorization.
  """
  @spec save_authorized(%SIP.Context{}, map, %SIP.Uri{} | nil) ::
          {:registered, map}
          | {:unregistered, map}
          | {:error, {integer, String.t()}}
          | {:error, :down | :timeout}
  def save_authorized(sip_ctx = %SIP.Context{}, req, authorized_aor)
      when is_map(req) and
             (is_nil(authorized_aor) or is_struct(authorized_aor, SIP.Uri)) do
    SIP.Scenario.Monitor.note_command(:db, "registrar_save_authorized")

    Kelix.Module.safe_call(
      __MODULE__,
      {:save_authorized, req, sip_ctx.domain, sip_ctx.dialogpid, authorized_aor}
    )
  end

  def save_authorized(_sip_ctx, _req, _authorized_aor),
    do: {:error, {403, "Forbidden"}}

  @doc "Rewrite `req` to reach the AOR's registered contacts. `{:ok, [req]}` / `:notfound` / `{:error, r}`."
  @spec lookup(map) :: {:ok, [map]} | :notfound | {:error, term}
  def lookup(req), do: Kelix.Module.safe_call(__MODULE__, {:lookup, req})

  @doc """
  Where to call the AOR `req` asks for, as a `%SIP.B2bua.Peer{}` ready to hand to
  `b2bua_forward/3`.

  The B2BUA-shaped counterpart of `lookup/1`. `lookup/1` answers a *proxy*
  question — "rewrite this request, once per binding" — and hands back requests;
  a B2BUA builds its own forwarded request
  (`SIP.Msg.Ops.prepare_forwarded_request/2`) and needs a **peer** (design
  docs/design/DESIGN-FRAMEWORK.md#55-forking-the-kamailio-tm-model):

      case Kelix.Mod.Registrar.targets(ctx_get(:domain), req) do
        {:ok, peer}  -> b2bua_forward(req, peer, false)
        :notfound    -> b2bua_reply(req, 480, "Temporarily Unavailable")
        :no_aor      -> b2bua_reply(req, 400, "Bad Request")
        :unavailable -> b2bua_reply(req, 500, "Location Service Unavailable")
      end

  The peer's URIs are the live contacts, each stamped with its destination and
  registration flow — what `SIP.Transport.Selector` short-circuits on, so the
  call reaches a NATed device over the connection it registered on and skips
  DNS. Hence `use_srv: false` and `ruri: :peer`: a registered contact is reached
  by asking for it by name.

  Ordering is the Contact `q` parameter, highest first (RFC 3261 §20.10; absent
  means no stated preference, taken as the highest, 1.0), equal q keeping
  registration order. `uris` is therefore a list of **groups** — one per q value
  — and `fork: :parallel` rings a group all at once and walks the groups in
  order: kamailio's `lookup("location") + t_relay()`, and what RFC 3261 §16.6
  prescribes. A script wanting another policy edits the struct it gets back
  (`%{peer | fork: :serial}` rings them one at a time, `:none` tries the first
  and stops).

  The peer also names the AOR it was built for (`aor`, folded to the served
  domain and lower-cased as the store keys it): the leg dialled with it is
  stamped as that AOR's, and its call state pushed to whoever watches it
  (docs/design/DESIGN-PRESENCE.md, "Call occupancy").

  Returns `{:ok, peer}`, or one of three atoms, each mapping to one SIP answer:
  `:notfound` (no live binding — 480), `:no_aor` (the request carries no usable
  R-URI user part — 400), `:unavailable` (the store or this module could not
  answer — 500; the reason is logged here rather than returned).
  """
  @spec targets(String.t(), map()) ::
          {:ok, %SIP.B2bua.Peer{}} | :notfound | :no_aor | :unavailable
  def targets(domain, req) do
    case Kelix.Module.safe_call(__MODULE__, {:targets, domain, req}) do
      {:ok, _peer} = ok ->
        ok

      atom when atom in [:notfound, :no_aor] ->
        atom

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message:
            "targets for #{inspect(SIP.Msg.Ops.target_aor(req))}@#{domain} " <>
              "unavailable: #{inspect(reason)}"
        )

        :unavailable
    end
  end

  @doc """
  Where to call an AOR, **without a request that names it** — the call-queue
  case (acd-plan item 2): the caller's request names the queue, the queue
  chooses `alice@example.com`, and the registrar is asked for that AOR alone.

  Same answer as `targets/2`, same peer: the live contacts of
  `user@domain`, grouped by Contact `q`, the `aor` field stamped. Accepts the
  bare AOR string (`"alice@example.com"`, with or without the `sip:` scheme),
  downcased; the domain is folded to its nominal name.

  Returns `{:ok, peer}`, or `:notfound` (no live binding), `:no_aor` (not a
  `user@domain`), `:unavailable` (the store or this module could not answer —
  logged here rather than returned).
  """
  @spec targets_aor(String.t()) ::
          {:ok, %SIP.B2bua.Peer{}} | :notfound | :no_aor | :unavailable
  def targets_aor(aor) when is_binary(aor) do
    case Kelix.Module.safe_call(__MODULE__, {:targets_aor, aor}) do
      {:ok, _peer} = ok ->
        ok

      atom when atom in [:notfound, :no_aor] ->
        atom

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "targets for #{inspect(aor)} unavailable: #{inspect(reason)}"
        )

        :unavailable
    end
  end

  @doc """
  The shortest registration granted on `domain` (seconds).

  Exists so the script can put the mandatory `Min-Expires` header on the `423`
  `save/4` returns (RFC 3261 §10.3 step 7) without duplicating the bound: the
  module owns the policy, the script composes the response (§11.1). Falls back to
  the built-in default when the store is down.
  """
  @spec min_expires(String.t() | nil) :: pos_integer
  def min_expires(domain \\ nil) do
    case Kelix.Module.safe_call(__MODULE__, {:min_expires, domain}) do
      n when is_integer(n) and n > 0 -> n
      _ -> @min_expires
    end
  end

  @doc "Raw current contacts for an AOR (expired ones filtered out)."
  @spec bindings(String.t(), String.t()) :: [Contact.t()]
  def bindings(domain, aor), do: Kelix.Module.safe_call(__MODULE__, {:bindings, domain, aor})

  # A binding is tied to the dialog that created it **only over a
  # connection-oriented transport** (§6.3, WebRTC-critical): there the UA is
  # reachable over that one connection and nothing else, so losing it makes the
  # contact undialable and the binding a lie.
  #
  # Over a **connectionless** transport the opposite holds, and this is a property
  # of the transport mode, not of UDP specifically: one binding is shared by however
  # many dialogs the UA takes part in, so it cannot belong to any single one of them.
  # It lives its own life, bounded by `expires_at` and reclaimed by the periodic
  # sweep — the usrloc semantics. Monitoring the dialog there made a registration
  # evaporate as soon as that one dialog ended, which is exactly what a real handset
  # triggered on 2026-07-28. `SIP.Transport.connection_oriented?/1` is which is which.

  @doc """
  Does `aor` still hold a binding that reaches a device, **other than the ones
  `ending_dialog` owns**?

  The question a registration asks when it ends — its connection dropped, or it
  was not refreshed — before telling anyone the AOR is gone: another device of the
  same subscriber may be registered, and then it is not. The bindings of the
  ending dialog are left out because the store may not have dropped them yet; a
  binding over a connected transport whose dialog is already dead is left out for
  the same reason.

  `ending_dialog` is `nil` for the question asked right after a `save/2`.
  `false` too when the store cannot answer.
  """
  @spec registered?(String.t(), String.t(), pid | nil) :: boolean
  def registered?(domain, aor, ending_dialog \\ nil),
    do: devices(domain, aor, ending_dialog) != []

  @doc """
  The bindings of `aor` that reach a device, other than the ones `ending_dialog`
  owns — the bindings `registered?/3` counts, for a caller that needs to know
  WHICH devices they are (the presence collection gives each one a tuple). `[]`
  when the store cannot answer.
  """
  @spec devices(String.t(), String.t(), pid | nil) :: [Contact.t()]
  def devices(domain, aor, ending_dialog \\ nil) do
    case Kelix.Module.safe_call(__MODULE__, {:bindings, domain, aor}) do
      contacts when is_list(contacts) ->
        Enum.filter(contacts, &reaches_device?(&1, ending_dialog))

      _down ->
        []
    end
  end

  defp reaches_device?(%Contact{dialog_pid: pid}, ending) when is_pid(ending) and pid == ending,
    do: false

  defp reaches_device?(%Contact{dialog_pid: pid, flow_module: flow}, _ending) do
    if is_pid(pid) and SIP.Transport.connection_oriented?(flow),
      do: Process.alive?(pid),
      else: true
  end

  @doc """
  How long the registration held by this instance's dialog has left, in
  milliseconds: the latest expiry among the AOR's bindings that the dialog owns.

  `0` when the dialog owns none — never registered, removed, superseded by
  another dialog, or lapsed. `:infinity` when the store cannot answer: a scenario
  waiting on it then waits for its dialog to end rather than ending a registration
  it cannot see.

  The registration's own clock, not the dialog's: the dialog re-arms its lifetime
  on every REGISTER it receives, refused ones included, and on the lifetime asked
  rather than the one granted.
  """
  @spec remaining_ms(%SIP.Context{}) :: non_neg_integer | :infinity
  def remaining_ms(%SIP.Context{} = sip_ctx) do
    # `to_username/1`, not `%{to: %SIP.Uri{}}`: a parsed request carries To as the
    # raw header string, and only a hand-built one carries a struct.
    with %{} = req <- SIP.Session.CallUAS.stored_req(sip_ctx),
         user when is_binary(user) <- SIP.Msg.Ops.to_username(req) do
      remaining_ms_for_user(sip_ctx, user)
    else
      _no_register -> 0
    end
  end

  @doc """
  Explicit-AOR form for authenticated scripts: never re-read a later, untrusted
  `To` when deciding whether the dialog's registration is still running. `nil`,
  an invalid AOR, or one whose domain does not match the context after alias
  folding answers `0`.
  """
  @spec remaining_ms(%SIP.Context{}, %SIP.Uri{} | nil) :: non_neg_integer | :infinity
  def remaining_ms(
        %SIP.Context{domain: context_domain} = sip_ctx,
        %SIP.Uri{userpart: user, domain: authorized_domain}
      )
      when is_binary(user) and user != "" and is_binary(authorized_domain) and
             authorized_domain != "" and is_binary(context_domain) and context_domain != "" do
    if same_domain?(authorized_domain, context_domain),
      do: remaining_ms_for_user(sip_ctx, user),
      else: 0
  end

  def remaining_ms(%SIP.Context{}, _no_authorized_aor), do: 0

  defp remaining_ms_for_user(sip_ctx, user) do
    case bindings(sip_ctx.domain, user) do
      contacts when is_list(contacts) ->
        contacts
        |> Enum.filter(&(&1.dialog_pid == sip_ctx.dialogpid))
        |> Enum.map(&max(DateTime.diff(&1.expires_at, now(), :millisecond), 0))
        |> Enum.max(fn -> 0 end)

      {:error, _down} ->
        :infinity

      _no_register ->
        0
    end
  end

  @doc "All live bindings of a domain, as `%{aor => [Contact]}` (for status/CLI)."
  @spec all(String.t()) :: %{optional(String.t()) => [Contact.t()]}
  def all(domain), do: Kelix.Module.safe_call(__MODULE__, {:all, domain})

  @doc "Subscribe `pid` to `{:registrar, event, \"aor@domain\"}` events for `uri` (may be unregistered)."
  @spec subscribe_register_event(SIP.Uri.t(), pid) :: :ok
  def subscribe_register_event(uri, pid),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe, uri, pid})

  @spec unsubscribe_register_event(SIP.Uri.t(), pid) :: :ok
  def unsubscribe_register_event(uri, pid),
    do: Kelix.Module.safe_call(__MODULE__, {:unsubscribe, uri, pid})

  @doc """
  Subscribe `pid` to every domain's registration-count changes — the
  registrations half of `Kelix.Control.subscribe_domain_counters/1`. `pid`
  gets `{:kelix_domain_counter, domain, :registrations, count}` each time an
  AOR registers, unregisters, expires or is dropped on any domain; monitored,
  so a dead/disconnected subscriber is dropped on its own.
  """
  @spec subscribe_domain_counters(pid) :: :ok
  def subscribe_domain_counters(pid),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe_counters, pid})

  @doc "Stop a subscription started by `subscribe_domain_counters/1`."
  @spec unsubscribe_domain_counters(pid) :: :ok
  def unsubscribe_domain_counters(pid),
    do: Kelix.Module.safe_call(__MODULE__, {:unsubscribe_counters, pid})

  @doc """
  Subscribe `pid` to `domain`'s registration detail — the registrations half of
  `Kelix.Control.subscribe_registrations/2`.
  `pid` gets `{:kelix_registrations, domain, {:upsert, %{domain, aor, contacts}}}`
  each time an AOR gains or keeps a live contact, and `{:kelix_registrations,
  domain, {:remove, aor}}` when its last one goes; monitored, so a
  dead/disconnected subscriber is dropped on its own.
  """
  @spec subscribe_registrations(String.t(), pid) :: :ok
  def subscribe_registrations(domain, pid),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe_detail, domain, pid})

  @doc "Stop a subscription started by `subscribe_registrations/2`."
  @spec unsubscribe_registrations(String.t(), pid) :: :ok
  def unsubscribe_registrations(domain, pid),
    do: Kelix.Module.safe_call(__MODULE__, {:unsubscribe_detail, domain, pid})

  @doc """
  Administratively remove an AOR's binding(s) (`kelictl registration remove`). `contact`
  is a specific contact-URI string, or `:all` to drop the whole AOR. Returns `:ok`,
  `:notfound`, or a facade error (`{:error, :down | :timeout}`).
  """
  @spec remove(String.t(), String.t(), String.t() | :all) :: :ok | :notfound | {:error, term}
  def remove(domain, aor, contact \\ :all),
    do: Kelix.Module.safe_call(__MODULE__, {:remove, domain, downcase(aor), contact})

  @doc """
  Drop every binding of every AOR of `domain` — a domain deleted, or created again
  under a name that held one. `domain` is the canonical name, used as is: the
  domain is no longer in `Kelix.Domains` when this runs, so nothing may be folded
  through it. Subscribers are told of each AOR, as `remove/3` tells them.
  `{:ok, aors_removed}`, or a facade error.
  """
  @spec purge_domain(String.t()) :: {:ok, non_neg_integer} | {:error, term}
  def purge_domain(domain) when is_binary(domain),
    do: Kelix.Module.safe_call(__MODULE__, {:purge_domain, domain})

  # ── GenServer ────────────────────────────────────────────────────────────────

  @impl true
  def init(opts) do
    sweep_ms = Keyword.get(opts, :sweep_ms, @sweep_ms)
    Process.send_after(self(), :sweep, sweep_ms)

    {:ok,
     %__MODULE__{
       max_contacts: Keyword.get(opts, :max_contacts_per_aor, @default_max_contacts),
       min_expires: Keyword.get(opts, :min_expires, @min_expires),
       default_expires: Keyword.get(opts, :default_expires, @default_expires),
       sweep_ms: sweep_ms
     }}
  end

  @impl true
  def handle_call({:save, req, domain, dialog_pid, info}, _from, state),
    do: save_reply(state, req, domain, dialog_pid, info, :legacy_save)

  def handle_call({:save_authorized, req, domain, dialog_pid, authorized_aor}, _from, state)
      when is_nil(authorized_aor) or is_struct(authorized_aor, SIP.Uri),
      do: save_reply(state, req, domain, dialog_pid, nil, authorized_aor)

  def handle_call({:save_authorized, _req, _domain, _dialog_pid, _authorized_aor}, _from, state),
    do: {:reply, {:error, {403, "Forbidden"}}, state}

  def handle_call({:lookup, req}, _from, state) do
    {:reply, do_lookup(state, req), state}
  end

  def handle_call({:targets, domain, req}, _from, state) do
    {:reply, do_targets(state, domain, req), state}
  end

  def handle_call({:targets_aor, aor}, _from, state) do
    {:reply, do_targets_aor(state, aor), state}
  end

  def handle_call({:min_expires, domain}, _from, state),
    do: {:reply, bounds(state, domain).min_expires, state}

  def handle_call({:bindings, domain, aor}, _from, state) do
    {:reply, live_contacts(state, domain, downcase(aor)), state}
  end

  def handle_call({:all, domain}, _from, state) do
    result =
      case Map.get(state.tables, domain) do
        nil ->
          %{}

        tid ->
          for {aor, _} <- :ets.tab2list(tid),
              into: %{},
              do: {aor, live_contacts(state, domain, aor)}
      end

    {:reply, result, state}
  end

  def handle_call({:subscribe, uri, pid}, _from, state) do
    key = aor_key(uri)
    subs = Map.update(state.subs, key, MapSet.new([pid]), &MapSet.put(&1, pid))
    {:reply, :ok, %{state | subs: subs}}
  end

  def handle_call({:unsubscribe, uri, pid}, _from, state) do
    key = aor_key(uri)
    subs = Map.update(state.subs, key, MapSet.new(), &MapSet.delete(&1, pid))
    {:reply, :ok, %{state | subs: subs}}
  end

  def handle_call({:subscribe_counters, pid}, _from, state) do
    if MapSet.member?(state.count_subs, pid) do
      {:reply, :ok, state}
    else
      ref = Process.monitor(pid)

      state = %{
        state
        | count_subs: MapSet.put(state.count_subs, pid),
          count_mons: Map.put(state.count_mons, ref, pid)
      }

      {:reply, :ok, state}
    end
  end

  def handle_call({:unsubscribe_counters, pid}, _from, state) do
    {:reply, :ok, drop_count_sub(state, pid)}
  end

  def handle_call({:subscribe_detail, domain, pid}, _from, state) do
    already? = MapSet.member?(Map.get(state.detail_subs, domain, MapSet.new()), pid)

    if already? do
      {:reply, :ok, state}
    else
      ref = Process.monitor(pid)

      state = %{
        state
        | detail_subs:
            Map.update(state.detail_subs, domain, MapSet.new([pid]), &MapSet.put(&1, pid)),
          detail_mons: Map.put(state.detail_mons, ref, {domain, pid})
      }

      {:reply, :ok, state}
    end
  end

  def handle_call({:unsubscribe_detail, domain, pid}, _from, state) do
    {:reply, :ok, drop_detail_sub(state, domain, pid)}
  end

  def handle_call({:remove, domain, aor, which}, _from, state) do
    {reply, state2} = do_remove(state, domain, aor, which)
    {:reply, reply, state2}
  end

  def handle_call({:purge_domain, domain}, _from, state) do
    tid = Map.get(state.tables, domain)
    aors = if tid, do: for({aor, _contacts} <- :ets.tab2list(tid), do: aor), else: []

    state =
      Enum.reduce(aors, state, fn aor, st ->
        :ets.delete(tid, aor)
        st = demonitor_aor(st, domain, aor)
        notify(st, domain, aor, :unregistered)
        st
      end)

    {:reply, {:ok, length(aors)}, state}
  end

  # ── save ─────────────────────────────────────────────────────────────────────

  defp save_reply(state, req, domain, dialog_pid, info, authorized_aor) do
    case do_save(state, req, domain, dialog_pid, info, authorized_aor) do
      {verdict, granted, state2} when verdict in [:registered, :unregistered] ->
        {:reply, {verdict, granted}, state2}

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  defp do_save(state, req, domain, dialog_pid, info, authorized_aor) do
    with {:ok, requested_aor} <- aor_of(req),
         :ok <- authorize_aor(requested_aor, authorized_aor, domain, req),
         aor = downcase(requested_aor.userpart),
         contacts = List.wrap(Map.get(req, :contact)) |> Enum.reject(&is_nil/1),
         header_exp = SIP.Msg.Ops.expires_header(req),
         {:ok, actions} <- plan_contacts(contacts, header_exp, bounds(state, domain)) do
      apply_actions(state, domain, aor, actions, req, dialog_pid, info)
    end
  end

  @doc false
  # Expiry policy for a domain: `[domain.registrar]` in domains.toml overrides the
  # store-wide `[module.registrar]` block, which overrides the built-in defaults
  # (design §16 #8 — per-domain bounds live with the domain they serve).
  #
  # `default_expires` is both the value granted when the request asks for nothing
  # AND the ceiling on what is granted; `min_expires` is the floor below which the
  # request is refused with 423.
  def bounds(state, domain) do
    per_domain = domain_registrar_block(domain)

    %{
      min_expires: per_domain[:min_expires] || state.min_expires,
      default_expires: per_domain[:default_expires] || state.default_expires
    }
  end

  # the [domain.registrar] block of `domain`, or %{} (Domains not running, unknown
  # domain, registrar not enabled — every one of them a "no override" case)
  defp domain_registrar_block(domain) when is_binary(domain) do
    with pid when not is_nil(pid) <- Process.whereis(Kelix.Domains),
         %Kelix.Domain{registrar: %{} = block} <-
           Kelix.Domains.lookup(Kelix.Domains.current(), domain) do
      block
    else
      _ -> %{}
    end
  end

  defp domain_registrar_block(_domain), do: %{}

  # Decide, per contact, whether to add (with granted expires) or remove (expires 0).
  defp plan_contacts([], _header, _min), do: {:error, {400, "No Contact"}}

  # `Contact: *` — remove every binding of the AOR (RFC 3261 §10.2.2). It is only
  # legal alone and with `Expires: 0`; anything else is a malformed request, not a
  # partial wildcard.
  defp plan_contacts(contacts, header_exp, bounds) when is_list(contacts) do
    if Enum.any?(contacts, &wildcard?/1) do
      cond do
        length(contacts) > 1 ->
          {:error, {400, "Wildcard Contact must be the only one"}}

        header_or_default(header_exp, bounds) != 0 ->
          {:error, {400, "Wildcard Contact requires Expires: 0"}}

        true ->
          {:ok, [:remove_all]}
      end
    else
      plan_each_contact(contacts, header_exp, bounds)
    end
  end

  defp cseq_number([number, _method]) when is_integer(number), do: number
  defp cseq_number(_cseq), do: nil

  defp wildcard?(:*), do: true
  defp wildcard?("*"), do: true
  defp wildcard?(_), do: false

  defp plan_each_contact(contacts, header_exp, bounds) do
    Enum.reduce_while(contacts, {:ok, []}, fn c, {:ok, acc} ->
      exp = requested_expires(c, header_exp, bounds)

      cond do
        exp == 0 -> {:cont, {:ok, [{:remove, c} | acc]}}
        exp < bounds.min_expires -> {:halt, {:error, {423, "Interval Too Brief"}}}
        true -> {:cont, {:ok, [{:add, c, min(exp, bounds.default_expires)} | acc]}}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      err -> err
    end
  end

  defp apply_actions(state, domain, aor, actions, req, dialog_pid, info) do
    tid = table_for(state, domain)
    state = put_table(state, domain, tid)
    existing = live_contacts_from(tid, aor)

    # A removal takes out the bindings it NAMES (RFC 3261 §10.3 step 7); only the
    # `Contact: *` wildcard takes out all of them. Removing every binding on any
    # un-REGISTER was un-registering a subscriber's other devices whenever one
    # handset signed off.
    kept =
      if actions == [:remove_all],
        do: [],
        else: drop_contacts(existing, for({:remove, c} <- actions, do: binding_key(c)))

    flow = SIP.Msg.Ops.arrival_flow(req)

    added =
      for {:add, c, exp} <- actions do
        %Contact{
          contact: c,
          received: flow.received,
          flow_pid: flow.tp_pid,
          flow_module: flow.tp_module,
          dialog_pid: dialog_pid,
          instance: contact_param(c, "+sip.instance"),
          reg_id: contact_param(c, "reg-id"),
          methods: contact_param(c, "methods"),
          user_agent: Map.get(req, :useragent),
          callid: Map.get(req, :callid),
          cseq: cseq_number(Map.get(req, :cseq)),
          info: info,
          expires_at: DateTime.add(now(), exp, :second)
        }
      end

    merged = upsert(kept, added)

    cond do
      merged == [] ->
        :ets.delete(tid, aor)
        state = demonitor_aor(state, domain, aor)
        notify(state, domain, aor, :unregistered)
        {:unregistered, granted(aor, [], 0), state}

      length(merged) > state.max_contacts ->
        # HIGH-01: a binding-table flood past max_contacts is refused after a
        # successful authentication — the abuser is known, which is exactly what
        # the log could not say until now (this refusal previously left no line
        # at all). Deliberately not a fail2ban reason: a misprovisioned phone
        # with too many contacts is not an address to ban.
        {proto, ip, port} = SIP.Msg.Ops.source_flow(req) || {nil, nil, nil}

        Elixip.Security.report(%Elixip.Security.Incident{
          type: :auth_failure,
          src: ip,
          port: port,
          proto: proto,
          method: :REGISTER,
          realm: domain,
          user: aor,
          reason: :too_many_contacts
        })

        Logger.warning(
          module: __MODULE__,
          message:
            "REGISTER for #{aor}@#{domain} refused: #{length(merged)} bindings exceed " <>
              "max_contacts (#{state.max_contacts})"
        )

        {:error, {403, "Too many contacts"}}

      true ->
        :ets.insert(tid, {aor, merged})
        # `merged`, not `added`: RFC 3261 §10.3 step 8 wants the 200 OK to
        # enumerate ALL current bindings, so a UA refreshing one of its two
        # contacts still learns about the other.
        # Monitor the backing dialog so a connected-transport drop invalidates the
        # binding (§6.3, WebRTC-critical).
        state = ensure_monitor(state, domain, aor, dialog_pid, flow.tp_module)
        state = supersede_owners(state, domain, aor, existing, added, dialog_pid)
        notify(state, domain, aor, :registered)
        {:registered, granted(aor, merged, granted_expires(actions)), state}
    end
  end

  # ── administrative removal (kelictl registration remove) ─────────────────────

  defp do_remove(state, domain, aor, which) do
    case Map.get(state.tables, domain) do
      nil -> {:notfound, state}
      tid -> remove_from(state, domain, aor, which, tid, live_contacts_from(tid, aor))
    end
  end

  defp remove_from(state, _domain, _aor, _which, _tid, []), do: {:notfound, state}

  defp remove_from(state, domain, aor, :all, tid, _contacts) do
    :ets.delete(tid, aor)
    state = demonitor_aor(state, domain, aor)
    notify(state, domain, aor, :unregistered)
    {:ok, state}
  end

  defp remove_from(state, domain, aor, contact_str, tid, contacts) do
    kept = Enum.reject(contacts, &(uri_key(&1.contact) == contact_str))

    cond do
      kept == contacts ->
        {:notfound, state}

      kept == [] ->
        :ets.delete(tid, aor)
        state = demonitor_aor(state, domain, aor)
        notify(state, domain, aor, :unregistered)
        {:ok, state}

      true ->
        :ets.insert(tid, {aor, kept})
        notify(state, domain, aor, :registered)
        {:ok, state}
    end
  end

  # ── expiry sweep + connected-flow monitoring ─────────────────────────────────

  @impl true
  def handle_info(:sweep, state) do
    state = Enum.reduce(Map.keys(state.tables), state, &sweep_domain(&2, &1))
    Process.send_after(self(), :sweep, state.sweep_ms)
    {:noreply, state}
  end

  # a monitored dialog/flow died: drop its bindings and emit :disconnected
  def handle_info({:DOWN, ref, :process, dead_pid, _reason}, state) do
    case Map.pop(state.mons, ref) do
      {nil, _} ->
        {:noreply, state |> drop_count_sub_by_ref(ref) |> drop_detail_sub_by_ref(ref)}

      {{domain, aor, _pid}, mons} ->
        tid = Map.get(state.tables, domain)

        remaining =
          tid && live_contacts_from(tid, aor) |> Enum.reject(&(&1.dialog_pid == dead_pid))

        store_or_delete(tid, aor, remaining || [])
        notify(state, domain, aor, :disconnected)
        {:noreply, %{state | mons: mons}}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp sweep_domain(state, domain) do
    tid = Map.get(state.tables, domain)

    Enum.reduce(:ets.tab2list(tid), state, fn {aor, contacts}, st ->
      {live, expired} = Enum.split_with(contacts, &(not expired?(&1)))

      if expired == [] do
        st
      else
        store_or_delete(tid, aor, live)
        notify(st, domain, aor, :expired)
        if live == [], do: demonitor_aor(st, domain, aor), else: st
      end
    end)
  end

  defp store_or_delete(tid, aor, []), do: :ets.delete(tid, aor)
  defp store_or_delete(tid, aor, contacts), do: :ets.insert(tid, {aor, contacts})

  # Only over a connection-oriented transport: see above `registered?/3`.
  defp ensure_monitor(state, domain, aor, pid, flow) do
    if is_pid(pid) and SIP.Transport.connection_oriented?(flow),
      do: monitor_dialog(state, domain, aor, pid),
      else: state
  end

  defp monitor_dialog(state, domain, aor, pid) do
    already? = Enum.any?(state.mons, fn {_ref, key} -> key == {domain, aor, pid} end)

    if already? do
      state
    else
      ref = Process.monitor(pid)
      %{state | mons: Map.put(state.mons, ref, {domain, aor, pid})}
    end
  end

  # One binding, one session. A binding is re-registered by a dialog other than the
  # one that owns it — a different Call-ID naming the same contact — so the previous
  # dialog owns nothing any more: it is superseded, and its registrar instance must
  # go with it.
  #
  # This is what a client re-enabling its account produces (Linphone, 2026-08-11):
  # it re-registers its previous Call-ID *and* opens a new one within the same
  # second, both naming the same contact and the same `+sip.instance`. `upsert/2`
  # then leaves one binding and two live sessions, the loser's being a session that
  # claims a registration it does not hold — visible in `kelictl monitor`, and about
  # to un-register a binding that is no longer its own.
  #
  # Whatever the transport, unlike the dialog *monitor* above: over UDP the previous
  # dialog is just as stale, and nothing else there would ever notice — no
  # connection drops, so it would sit out a full registration lifetime.
  #
  # Demonitored before it is told to end, so the death we cause does not come back
  # through `handle_info({:DOWN, …})` as a `:disconnected` for an AOR that is still
  # registered.
  defp supersede_owners(state, domain, aor, existing, added, dialog_pid)
       when is_pid(dialog_pid) do
    rebound = MapSet.new(added, &binding_key(&1))

    existing
    |> Enum.filter(fn %Contact{dialog_pid: owner} = c ->
      is_pid(owner) and owner != dialog_pid and MapSet.member?(rebound, binding_key(c))
    end)
    |> Enum.uniq_by(& &1.dialog_pid)
    |> Enum.reduce(state, fn %Contact{dialog_pid: owner}, st ->
      Logger.info(
        module: __MODULE__,
        message:
          "#{aor}@#{domain}: binding re-registered by #{inspect(dialog_pid)}, " <>
            "superseding #{inspect(owner)}"
      )

      st = demonitor_owner(st, domain, aor, owner)
      SIP.Dialog.terminate(owner, :superseded)
      st
    end)
  end

  # No dialog behind this save (the programmatic form: tests, seeding the store) —
  # nothing to hand the registration over to, so nothing is superseded either.
  defp supersede_owners(state, _domain, _aor, _existing, _added, _dialog_pid), do: state

  defp demonitor_owner(state, domain, aor, pid) do
    case Enum.find(state.mons, fn {_ref, key} -> key == {domain, aor, pid} end) do
      nil ->
        state

      {ref, _key} ->
        Process.demonitor(ref, [:flush])
        %{state | mons: Map.delete(state.mons, ref)}
    end
  end

  defp demonitor_aor(state, domain, aor) do
    {to_drop, kept} =
      Enum.split_with(state.mons, fn {_ref, {d, a, _pid}} -> d == domain and a == aor end)

    Enum.each(to_drop, fn {ref, _} -> Process.demonitor(ref, [:flush]) end)
    %{state | mons: Map.new(kept)}
  end

  # ── lookup ───────────────────────────────────────────────────────────────────

  defp do_lookup(state, req) do
    with %SIP.Uri{userpart: user, domain: dom} when is_binary(user) <- Map.get(req, :ruri) do
      aor = downcase(user)
      domain = fold_alias(dom)

      case live_contacts(state, domain, aor) do
        [] -> :notfound
        contacts -> {:ok, Enum.map(contacts, &rewrite(req, &1))}
      end
    else
      _ -> {:error, :no_ruri}
    end
  end

  # ── targets (B2BUA-shaped lookup) ────────────────────────────────────────────

  defp do_targets(state, domain, req) when is_binary(domain) do
    case SIP.Msg.Ops.target_aor(req) do
      aor when is_binary(aor) -> peer_for(state, domain, aor)
      _no_aor -> :no_aor
    end
  end

  defp do_targets(_state, _domain, _req), do: :no_aor

  # The AOR given whole, as a queue names an agent: `user@domain`.
  defp do_targets_aor(state, aor) when is_binary(aor) do
    aor = String.trim(aor)

    aor =
      if String.slice(aor, 0, 4) |> String.downcase() == "sip:",
        do: String.slice(aor, 4..-1//1),
        else: aor

    case String.split(aor, "@") do
      [user, domain] when user != "" and domain != "" ->
        peer_for(state, String.downcase(domain), user)

      _ ->
        :no_aor
    end
  end

  defp do_targets_aor(_state, _aor), do: :no_aor

  # One reading of "the peer for this AOR on this domain": fold the alias,
  # downcase, read the live contacts, group them by q.
  defp peer_for(state, domain, aor) do
    domain = fold_alias(domain)
    aor = downcase(aor)

    case live_contacts(state, domain, aor) do
      [] ->
        :notfound

      contacts ->
        {:ok,
         %SIP.B2bua.Peer{
           uris: q_groups(contacts),
           use_srv: false,
           ruri: :peer,
           fork: :parallel,
           aor: %SIP.Uri{scheme: "sip:", userpart: aor, domain: domain}
         }}
    end
  end

  # The contacts as RFC 3261 §16.6 says to try them: one group per q value,
  # highest first, each group a list to ring **together**. Equal q keeps
  # registration order inside its group, which is what `Enum.group_by/2`
  # preserves and what decides who is dialled first when the group is really a
  # rung of one.
  defp q_groups(contacts) do
    contacts
    |> Enum.group_by(&q_of/1)
    |> Enum.sort_by(fn {q, _} -> q end, :desc)
    |> Enum.map(fn {_q, group} -> Enum.map(group, &target_uri/1) end)
  end

  # The Contact `q` (RFC 3261 §20.10): 0..1, highest preference first. Absent
  # means the device stated no preference, which ranks it top — the single-contact
  # case, i.e. nearly all of them, must not sort below one that asked for 0.3.
  # Junk is read as absent rather than raising: an unparsable q is a reason to
  # ignore the preference, not to fail the call.
  defp q_of(%Contact{contact: uri}) do
    with {:ok, v} <- SIP.Uri.get_header_param(uri, "q"),
         {q, _rest} <- Float.parse(v) do
      q
    else
      _ -> 1.0
    end
  end

  # A copy of req with its R-URI replaced by the stored contact + the resolved
  # destination and flow.
  defp rewrite(req, %Contact{} = binding), do: Map.put(req, :ruri, target_uri(binding))

  # The stored contact stamped with the destination and flow it registered over:
  # `SIP.Msg.Ops.reach_contact/2`, the one reading of how a registered device is
  # reached (its `+sip.instance` carried along, so a relay fanning a MESSAGE out
  # can name the devices it reached as the Silo remembers them).
  defp target_uri(%Contact{contact: c} = binding) do
    SIP.Msg.Ops.reach_contact(c, %{
      received: binding.received,
      tp_pid: binding.flow_pid,
      tp_module: binding.flow_module
    })
  end

  # ── contact / expires helpers ────────────────────────────────────────────────

  # The lifetime one contact asks for. The RFC 3261 §10.2.4 precedence (and its
  # tolerance for a valueless or junk `;expires`) is the framework's, read once in
  # SIP.Msg.Ops — see CLAUDE.md, Message Layer. What is ours is the *policy*: the
  # per-domain `default_expires` used when neither the contact nor the header says.
  defp requested_expires(contact, header_exp, bounds),
    do: SIP.Msg.Ops.contact_expires(contact, header_exp, bounds.default_expires)

  defp header_or_default(exp, _bounds) when is_integer(exp), do: exp
  defp header_or_default(_exp, bounds), do: bounds.default_expires

  defp granted_expires(actions) do
    case for({:add, _c, exp} <- actions, do: exp) do
      [exp | _] -> exp
      [] -> 0
    end
  end

  # Each returned contact carries its OWN remaining lifetime as an `expires`
  # Contact header parameter (`c-p-expires`, RFC 3261 §25.1, hence
  # `set_header_param/3`), so a 200 OK enumerating several bindings is accurate per
  # binding instead of stamping them all with the expiry of the one just refreshed.
  defp granted(aor, contacts, expires) do
    %{aor: aor, contacts: Enum.map(contacts, &contact_with_expires/1), expires: expires}
  end

  defp contact_with_expires(%Contact{contact: uri, expires_at: at}) do
    SIP.Uri.set_header_param(uri, "expires", to_string(remaining_seconds(at)))
  end

  defp remaining_seconds(at), do: max(DateTime.diff(at, now(), :second), 0)

  # ── storage helpers ──────────────────────────────────────────────────────────

  defp table_for(state, domain) do
    case Map.get(state.tables, domain) do
      nil -> :ets.new(:"kelix_usrloc_#{domain}", [:set, :private])
      tid -> tid
    end
  end

  defp put_table(state, domain, tid), do: %{state | tables: Map.put(state.tables, domain, tid)}

  defp live_contacts(state, domain, aor) do
    case Map.get(state.tables, domain) do
      nil -> []
      tid -> live_contacts_from(tid, aor)
    end
  end

  defp live_contacts_from(tid, aor) do
    case :ets.lookup(tid, aor) do
      [{^aor, contacts}] -> Enum.filter(contacts, &(not expired?(&1)))
      [] -> []
    end
  end

  defp expired?(%Contact{expires_at: at}), do: DateTime.compare(now(), at) != :lt

  defp drop_contacts(contacts, keys) do
    Enum.reject(contacts, &(binding_key(&1) in keys))
  end

  # replace same-identity existing contacts with the new ones, then append the rest
  defp upsert(existing, added) do
    added_keys = MapSet.new(added, &binding_key/1)
    Enum.reject(existing, &(binding_key(&1) in added_keys)) ++ added
  end

  @doc false
  # Identity of a binding.
  #
  # `+sip.instance` (+ `reg-id`) when the UA offers them: that is RFC 5626's whole
  # point — it names the **device**, so the same phone reaching us from a new address
  # REPLACES its binding instead of adding a second one. Keying on the contact URI
  # alone is why a handset has to drop its old contact by hand on every network
  # change, and why a NAT rebind used to leave a stale binding behind.
  #
  # Falling back to the URI keeps RFC 3261 behaviour for UAs that offer no instance.
  def binding_key(%Contact{contact: uri}), do: binding_key(uri)

  def binding_key(%SIP.Uri{} = uri) do
    case contact_param(uri, "+sip.instance") do
      nil -> {:uri, uri_key(uri)}
      # reg-id absent means "one flow", RFC 5626 §4.1 — not the same binding as an
      # explicit reg-id, so it gets its own slot rather than being folded into one.
      instance -> {:instance, instance, contact_param(uri, "reg-id")}
    end
  end

  # Contact HEADER parameters (`+sip.instance`, `reg-id`, `methods` — all of them
  # `contact-params`, hence `get_header_param/2`). They reach us quoted
  # (`+sip.instance="<urn:uuid:…>"`), which a URI parameter could not even be:
  # compare and store the value, not the quoting.
  defp contact_param(%SIP.Uri{} = uri, name) do
    case SIP.Uri.get_header_param(uri, name) do
      {:ok, value} when is_binary(value) -> String.trim(value, "\"")
      _ -> nil
    end
  end

  defp contact_param(_other, _name), do: nil

  # ── events ───────────────────────────────────────────────────────────────────

  defp notify(state, domain, aor, event) do
    key = "#{aor}@#{domain}"

    for pid <- Map.get(state.subs, key, MapSet.new()) do
      send(pid, {:registrar, event, key})
    end

    # registered/unregistered/expired/disconnected all can change how many AORs
    # this domain has live — every entry left in its table has a live contact
    # (emptied entries are deleted, see apply_actions/remove_from/sweep_domain),
    # so the table's own size is the same count `Control.domain/1` shows.
    broadcast_count(state, domain)
    broadcast_detail(state, domain, aor)

    # observability (§11): registrar lifecycle counter, per domain
    Kelix.Metrics.Emit.registrar_event(domain, event)
    :ok
  end

  defp broadcast_count(state, domain) do
    count =
      case Map.get(state.tables, domain) do
        nil -> 0
        tid -> :ets.info(tid, :size)
      end

    for pid <- state.count_subs do
      send(pid, {:kelix_domain_counter, domain, :registrations, count})
    end

    :ok
  end

  # Skips the render entirely when nobody asked for this domain's detail — the
  # registrar's hot path (every REGISTER), so a domain nobody is watching must
  # cost nothing beyond the `count_subs` push above.
  defp broadcast_detail(state, domain, aor) do
    subs = Map.get(state.detail_subs, domain, MapSet.new())

    # `MapSet.size/1`: a MapSet is a struct, and `map_size/1` of it is never 0.
    if MapSet.size(subs) == 0 do
      :ok
    else
      msg =
        case live_contacts(state, domain, aor) do
          [] -> {:remove, aor}
          contacts -> {:upsert, render_registration(domain, aor, contacts)}
        end

      for pid <- subs, do: send(pid, {:kelix_registrations, domain, msg})
      :ok
    end
  end

  # Rendered the same shape `Kelix.Control.registration_row/3` builds — kept
  # separate rather than shared: the core cannot reference this module's struct
  # at compile time (§16.12, CLAUDE.md), so it renders through `Map.get`
  # structurally instead, and this side owns `%Contact{}` directly.
  defp render_registration(domain, aor, contacts),
    do: %{domain: domain, aor: aor, contacts: Enum.map(contacts, &render_contact/1)}

  defp render_contact(%Contact{contact: uri} = c) do
    %{
      uri: uri_string(uri),
      expires_in: remaining_seconds(c.expires_at),
      source: source_string(c.received),
      transport: transport_string(c.flow_module),
      instance: c.instance,
      reg_id: c.reg_id,
      methods: c.methods,
      user_agent: c.user_agent,
      callid: c.callid,
      cseq: c.cseq
    }
  end

  defp uri_string(%SIP.Uri{} = uri) do
    case SIP.Uri.serialize(uri) do
      {:ok, s} -> s
      _ -> inspect(uri)
    end
  end

  defp source_string({proto, ip, port}) when is_tuple(ip) do
    case :inet.ntoa(ip) do
      {:error, _} -> nil
      addr -> "#{proto} #{addr}:#{port}"
    end
  end

  defp source_string(_received), do: nil

  defp transport_string(module) when is_atom(module) and not is_nil(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :transport_str, 0),
      do: module.transport_str(),
      else: nil
  end

  defp transport_string(_module), do: nil

  defp drop_count_sub(state, pid) do
    case Enum.find(state.count_mons, fn {_ref, p} -> p == pid end) do
      nil ->
        state

      {ref, _pid} ->
        Process.demonitor(ref, [:flush])

        %{
          state
          | count_subs: MapSet.delete(state.count_subs, pid),
            count_mons: Map.delete(state.count_mons, ref)
        }
    end
  end

  defp drop_count_sub_by_ref(state, ref) do
    case Map.pop(state.count_mons, ref) do
      {nil, _} ->
        state

      {pid, mons} ->
        %{state | count_mons: mons, count_subs: MapSet.delete(state.count_subs, pid)}
    end
  end

  defp drop_detail_sub(state, domain, pid) do
    case Enum.find(state.detail_mons, fn {_ref, key} -> key == {domain, pid} end) do
      nil ->
        state

      {ref, _key} ->
        Process.demonitor(ref, [:flush])

        %{
          state
          | detail_subs:
              Map.update(state.detail_subs, domain, MapSet.new(), &MapSet.delete(&1, pid)),
            detail_mons: Map.delete(state.detail_mons, ref)
        }
    end
  end

  defp drop_detail_sub_by_ref(state, ref) do
    case Map.pop(state.detail_mons, ref) do
      {nil, _} ->
        state

      {{domain, pid}, mons} ->
        %{
          state
          | detail_mons: mons,
            detail_subs:
              Map.update(state.detail_subs, domain, MapSet.new(), &MapSet.delete(&1, pid))
        }
    end
  end

  # ── request field helpers ────────────────────────────────────────────────────

  # The requested AOR is the full To URI (§6.1, §16 #9). Beware: `SIPMsg` leaves `:to` as
  # the RAW header string (only `:ruri` and `:contact` are parsed into a
  # `%SIP.Uri{}`), so an inbound REGISTER arrives here with a binary — parse it.
  # A struct is accepted too: that is what a scenario/test hands over directly.
  defp aor_of(req) do
    case to_uri(Map.get(req, :to)) do
      %SIP.Uri{userpart: u} = uri when is_binary(u) and u != "" -> {:ok, uri}
      _ -> {:error, {400, "Missing To user-part (AOR)"}}
    end
  end

  defp to_uri(%SIP.Uri{} = uri), do: uri

  defp to_uri(header) when is_binary(header) do
    case SIP.Uri.parse(header) do
      {:ok, uri} -> uri
      _ -> nil
    end
  end

  defp to_uri(_), do: nil

  # `:legacy_save` is used only by the legacy, already-authorized programmatic
  # forms. Authenticated scripts must name the exact AOR authorized by AuthDb;
  # requested, authorized and context domains must all match after alias folding.
  defp authorize_aor(_requested, :legacy_save, _domain, _req), do: :ok

  defp authorize_aor(%SIP.Uri{} = requested, %SIP.Uri{} = authorized, domain, req) do
    if same_aor?(requested, authorized) and
         same_domain?(requested.domain, domain) and
         same_domain?(authorized.domain, domain),
       do: :ok,
       else: aor_mismatch(requested, authorized, domain, req)
  end

  defp authorize_aor(requested, authorized, domain, req),
    do: aor_mismatch(requested, authorized, domain, req)

  defp same_aor?(
         %SIP.Uri{userpart: requested_user, domain: requested_domain},
         %SIP.Uri{userpart: authorized_user, domain: authorized_domain}
       )
       when is_binary(requested_user) and is_binary(authorized_user) do
    downcase(requested_user) == downcase(authorized_user) and
      normalize_domain(requested_domain) == normalize_domain(authorized_domain)
  end

  defp same_aor?(_requested, _authorized), do: false

  defp same_domain?(left, right),
    do: normalize_domain(left) == normalize_domain(right)

  defp aor_mismatch(requested, authorized, domain, req) do
    Logger.warning(
      module: __MODULE__,
      message:
        "REGISTER AOR mismatch: requested #{inspect(requested)}, " <>
          "authorized #{inspect(authorized)}"
    )

    # HIGH-01: the registrar's AOR lock refused a save whose requested AOR is
    # not the one AuthDb authorized for this dialog. The request arrived over
    # the wire, so the refusal names its source like every auth-failure line.
    {proto, ip, port} = SIP.Msg.Ops.source_flow(req) || {nil, nil, nil}

    Elixip.Security.report(%Elixip.Security.Incident{
      type: :auth_failure,
      src: ip,
      port: port,
      proto: proto,
      method: :REGISTER,
      realm: domain,
      user: authorized_userpart(authorized),
      reason: :aor_mismatch
    })

    {:error, {403, "Forbidden"}}
  end

  # The incident names the account the dialog was actually authorized for; the
  # mismatch detail is in the log line beside it.
  defp authorized_userpart(%SIP.Uri{userpart: userpart}) when is_binary(userpart), do: userpart
  defp authorized_userpart(_), do: nil

  defp normalize_domain(nil), do: nil
  defp normalize_domain(domain), do: domain |> fold_alias() |> downcase()

  defp aor_key(%SIP.Uri{userpart: u, domain: d}), do: "#{downcase(u)}@#{fold_alias(d)}"

  # alias → nominal domain name
  defp fold_alias(host), do: Kelix.Domains.nominal(host)

  # Binding identity is the contact **URI**: RFC 3261 §10.2.4 compares bindings by
  # URI, so a refresh that merely changes `expires` has to REPLACE the binding
  # rather than add a second one. Contact *header* parameters are therefore
  # excluded — and `SIP.Uri.serialize_ruri/1` excludes exactly them (plus the
  # display name, which a handset is free to change without becoming a new
  # device), so the list of names this used to maintain by hand is gone.
  #
  # Keeping them in meant a handset that rebinds (old contact with `;expires=0`,
  # new one alongside) never got its old contact dropped — the key differed by that
  # very parameter — so the AOR accumulated stale contacts until
  # `max_contacts_per_aor` started refusing the next registration.
  #
  # `+sip.instance`/`reg-id` would make a *better* binding key than the URI (RFC
  # 5626 outbound), but that is its own feature; until then identity stays the URI,
  # as RFC 3261 has it.
  #
  # serialize_ruri/1 always succeeds on a %SIP.Uri{}, hence the hard match.
  defp uri_key(%SIP.Uri{} = u) do
    {:ok, s} = SIP.Uri.serialize_ruri(u)
    s
  end

  defp downcase(s) when is_binary(s), do: String.downcase(s)
  defp now(), do: DateTime.utc_now()
end
