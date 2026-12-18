defmodule Kelix.Control do
  @moduledoc """
  The control layer — the **single source of truth** for every administrative
  operation (design §10.1). Both frontals call into here and hold no business
  logic: `kelictl` (`Kelix.Control.CLI`, over Erlang RPC) and the REST API (P8).

  Every function delegates to an existing surface (`InstancePool`, `Domains`,
  `ScriptRegistry`, `MediaPool`, `Mod.Registrar`, …) and tolerates a surface being
  down (returns a value, never crashes the caller).

  Auth is a **frontal** concern (§10.3): neither this module nor a module's
  `handle_control/2` inspects credentials — they assume an authenticated caller.
  """
  require Logger

  @log_levels %{"debug" => :debug, "info" => :info, "warning" => :warning, "error" => :error}

  # ── read verbs ────────────────────────────────────────────────────────────────

  @doc "Version, uptime, counters, media-pool and node state (`kelictl status`)."
  @spec status() :: map
  def status() do
    %{
      node: node(),
      version: version(),
      uptime_ms: uptime_ms(),
      # Whether this node still tells upstream it takes traffic. A draining node looks
      # healthy in every other line here while answering 503 to the OPTIONS pings, so
      # it has to be visible: it is the difference between "nobody calls us" and
      # "we asked nobody to call us".
      draining: draining?(),
      options_allow: Kelix.Options.allow(),
      instances: safe(fn -> Kelix.InstancePool.stats() end, %{}),
      listeners: safe(fn -> Kelix.Listener.Supervisor.status() end, []),
      media_pool: safe(fn -> Kelix.MediaPool.status() end, []),
      modules: Map.keys(safe(fn -> Kelix.ModuleRegistry.all() end, %{})),
      # What each loaded module says about itself right now (conferences and
      # participants, for the conferencing module). Generic: a module that exports
      # `status/0` contributes a line, one that does not is simply absent — the core
      # names no module here.
      module_status: module_status(),
      domains_version: safe(fn -> Kelix.Domains.current().version end, 0)
    }
    |> Map.merge(domains_file())
  end

  # Whether a domain written through kelictl, the API or kelescope can reach the
  # disk, and whether a hand edit not reloaded blocks it — checked now, so a
  # permission fixed or a reload done shows without a restart.
  defp domains_file() do
    case Application.get_env(:kelixip, :domains_path) do
      nil ->
        %{
          domains_path: nil,
          domains_writable: nil,
          domains_write_error: nil,
          domains_file_changed: nil
        }

      path ->
        changed = safe(fn -> Kelix.Domains.file_changed?(Kelix.Domains.current(), path) end, nil)

        case Kelix.Domains.writable(path) do
          :ok ->
            %{domains_path: path, domains_writable: true, domains_write_error: nil}

          {:error, {:read_only, %{reason: reason, user: user}}} ->
            %{
              domains_path: path,
              domains_writable: false,
              domains_write_error: %{reason: to_string(reason), user: user}
            }
        end
        |> Map.put(:domains_file_changed, changed)
    end
  end

  defp module_status() do
    for {name, _entry} <- safe(fn -> Kelix.ModuleRegistry.all() end, %{}),
        summary = Kelix.ModuleRegistry.facade(name, :status, [], nil),
        is_map(summary),
        into: %{},
        do: {name, summary}
  end

  @doc """
  Scenarios in progress (`kelictl monitor`).

  Joins the two views that each hold half the answer, on the instance id:

    * `Kelix.InstancePool.list/0` — **which** instances exist (`id`, `domain`,
      `function`, `script`, `pid`). The `id` is what `shutdown_scenario/1`
      (`kelictl stop <id>`) takes, and no other command exposes it.
    * `FSL.Monitor` — **where each FSM is**: current `state`, the `event`
      that got it there, the last `command` it issued, and the `account` it serves.
      Reading the FSM state is the whole point of an FSL-driven server; without it
      the formalism is invisible from the outside. It also carries what SHAPE the
      call is: the `medias` it negotiated, the `mediaserver` carrying them and the
      `outbound` destination it was placed to.

  Rows the pool does not know about (a `spawn_fsm` child, keyed `{id, name}`) are not
  surfaced: the server spawns none today (`:uas_register` is not supported as a
  sub-FSM). A missing monitor row degrades to empty FSM columns, never an error.
  """
  @spec monitor() :: [map]
  def monitor() do
    fsm = safe(fn -> Map.new(FSL.Monitor.calls(), &{&1.slot, &1}) end, %{})

    for row <- safe(fn -> Kelix.InstancePool.list() end, []) do
      Kelix.InstancePool.join_row(row, Map.get(fsm, row.id))
    end
  end

  @doc """
  Subscribe `pid` to scenario changes as they happen (kelescope's live monitor),
  on the model of
  `Kelix.Mod.Registrar.subscribe_register_event/2`. Returns the current snapshot
  (`monitor/0`'s shape), taken in the same call that registers the subscriber so
  there is no window for a change to fall into; `pid` then receives
  `{:kelix_monitor, {:upsert, row}}`
  (rows in that same shape) as a scenario appears or its FSM state/event/command/
  account/media changes, and `{:kelix_monitor, {:remove, id}}` when it ends — no
  polling needed.

  `pid` can be a pid on another node (a clustered kelescope): `send/2` crosses
  nodes transparently once they share a cookie, and losing that connection is
  what drops the subscription (`Kelix.InstancePool` monitors `pid`).
  """
  @spec subscribe_monitor(pid()) :: [map]
  def subscribe_monitor(pid), do: safe(fn -> Kelix.InstancePool.subscribe_monitor(pid) end, [])

  @doc "Stop a subscription started by `subscribe_monitor/1`."
  @spec unsubscribe_monitor(pid()) :: :ok
  def unsubscribe_monitor(pid), do: Kelix.InstancePool.unsubscribe_monitor(pid)

  @doc """
  Subscribe `pid` to domain counter changes as they happen (kelescope's live
  domain list) — the active-calls half from
  `Kelix.InstancePool`, the registrations half from the registrar module (a
  no-op when it is not loaded: no domain ever registers, so nothing is missed).
  Returns the current snapshot (`domains/0`'s shape); `pid` then receives
  `{:kelix_domain_counter, domain, :active_calls | :registrations, count}` per
  counter change, no polling needed.
  """
  @spec subscribe_domain_counters(pid()) :: [map]
  def subscribe_domain_counters(pid) do
    Kelix.InstancePool.subscribe_domain_counters(pid)
    registrar_facade(:subscribe_domain_counters, [pid])
    domains()
  end

  @doc "Stop a subscription started by `subscribe_domain_counters/1`."
  @spec unsubscribe_domain_counters(pid()) :: :ok
  def unsubscribe_domain_counters(pid) do
    Kelix.InstancePool.unsubscribe_domain_counters(pid)
    registrar_facade(:unsubscribe_domain_counters, [pid])
    :ok
  end

  defp registrar_facade(fun, args),
    do: safe(fn -> Kelix.ModuleRegistry.facade("registrar", fun, args, :ok) end, :ok)

  @doc """
  Subscribe `pid` to one domain's registration detail as it changes (kelescope's
  live registrations panel) — a no-op when the
  registrar module is not loaded: no domain ever registers, so nothing is missed.
  `domain` is matched the way inbound traffic is — name and aliases,
  case-insensitively. Returns the same `%{domain, registrations}` entry
  `registrations/1` returns; `pid` then receives `{:kelix_registrations, domain,
  {:upsert, %{domain, aor, contacts}}}` (`domain` the canonical name) each time an
  AOR gains or keeps a live contact, and `{:kelix_registrations, domain, {:remove,
  aor}}` when its last one goes — no polling needed.
  """
  @spec subscribe_registrations(pid(), String.t()) :: {:ok, map} | {:error, :not_found}
  def subscribe_registrations(pid, domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain) do
      registrar_facade(:subscribe_registrations, [name, pid])
      {:ok, domain_registrations(name)}
    end
  end

  @doc "Stop a subscription started by `subscribe_registrations/2`."
  @spec unsubscribe_registrations(pid(), String.t()) :: :ok
  def unsubscribe_registrations(pid, domain) when is_binary(domain) do
    case resolve_domain(domain) do
      {:ok, name} -> registrar_facade(:unsubscribe_registrations, [name, pid])
      {:error, _} -> :ok
    end
  end

  @doc """
  Subscribe `pid` to one domain's presentities as they change (kelescope's live
  presence panel) — the model of `subscribe_registrations/2`, answered by the
  presence module, and an empty list when it is not loaded: nothing can be
  published nor watched without it, so nothing is missed.

  `domain` is matched the way inbound traffic is — name and aliases,
  case-insensitively. Returns `%{domain, presentities}`, one row per AOR the
  domain holds a publication or a watcher for:

      %{domain, aor, presentity_uri, status, activity, note, states, watchers}

  `status` is `"open"`, `"closed"` or `nil`, as a watcher of the `presence`
  package would be told; `states` and `watchers` are the rows `kelictl presence
  list` and `kelictl presence watchers` show. `pid` then receives
  `{:kelix_presence, domain, {:upsert, row}}` (`domain` the canonical name) each
  time a presentity changes, and `{:kelix_presence, domain, {:remove, aor}}` when
  nothing is published about it and nobody watches it any more — no polling
  needed.
  """
  @spec subscribe_presence(pid(), String.t()) :: {:ok, map} | {:error, :not_found}
  def subscribe_presence(pid, domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain) do
      rows =
        case presence_facade(:subscribe_presentities, [name, pid], {:ok, []}) do
          {:ok, rows} when is_list(rows) -> rows
          _down -> []
        end

      {:ok, %{domain: name, presentities: rows}}
    end
  end

  @doc "Stop a subscription started by `subscribe_presence/2`."
  @spec unsubscribe_presence(pid(), String.t()) :: :ok
  def unsubscribe_presence(pid, domain) when is_binary(domain) do
    case resolve_domain(domain) do
      {:ok, name} -> presence_facade(:unsubscribe_presentities, [name, pid], :ok)
      {:error, _} -> :ok
    end

    :ok
  end

  defp presence_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("presence", fun, args, default) end, default)

  @doc """
  Subscribe `pid` to the live calls of a served domain's users, as the
  `dialog_state` module follows them (docs/design/DESIGN-PRESENCE.md, "Call occupancy": the
  ACD's feed). Returns the rows as they stand; `pid` then receives
  `{:kelix_dialogs, domain, {:upsert, row}}` on every transition of a dialog and
  `{:kelix_dialogs, domain, {:remove, id}}` once it ended, no polling needed.

  `owner` is the process holding the subscription — monitor it and re-subscribe
  on `:DOWN`, or a module restart stops the push silently. `owner: nil` with an
  empty list is the answer when the module is not loaded.
  """
  @spec subscribe_dialogs(pid(), String.t()) ::
          {:ok, %{domain: String.t(), owner: pid() | nil, dialogs: [map]}} | {:error, :not_found}
  def subscribe_dialogs(pid, domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain) do
      case dialog_state_facade(:subscribe_dialogs, [name, pid], {:ok, %{owner: nil, dialogs: []}}) do
        {:ok, %{owner: owner, dialogs: rows}} ->
          {:ok, %{domain: name, owner: owner, dialogs: rows}}

        _down ->
          {:ok, %{domain: name, owner: nil, dialogs: []}}
      end
    end
  end

  @doc "Stop a subscription started by `subscribe_dialogs/2`."
  @spec unsubscribe_dialogs(pid(), String.t()) :: :ok
  def unsubscribe_dialogs(pid, domain) when is_binary(domain) do
    case resolve_domain(domain) do
      {:ok, name} -> dialog_state_facade(:unsubscribe_dialogs, [name, pid], :ok)
      {:error, _} -> :ok
    end

    :ok
  end

  defp dialog_state_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("dialog_state", fun, args, default) end, default)

  @doc """
  Subscribe `pid` to the queues of a served (ACD) domain as they change
  (kelescope's live queue view) — the model of `subscribe_dialogs/2`, answered
  by the queue module, and an empty list when it is not loaded: no queue can
  exist without it, so nothing is missed.

  `domain` is matched the way inbound traffic is — name and aliases,
  case-insensitively. Returns the queues as they stand, one row per queue as
  `show` renders it plus each member's live `state` (`available`,
  `ringing`, `on_call`, `wrapup`, `paused`, `absent`, `logged_out`) and the
  `waiting` calls with their `position` and `wait`. `pid` then receives
  `{:kelix_queues, domain, {:upsert, row}}` (`domain` the canonical name) at each
  member state change and each call entering or leaving the queue — a row is
  whole, never a diff — and `{:kelix_queues, domain, {:remove, slug}}` when the
  queue is deleted. No polling needed.

  `owner` is the process holding the subscription — monitor it and re-subscribe
  on `:DOWN`, or a module restart stops the push silently. `owner: nil` with an
  empty list is the answer when the queue module is not loaded.
  """
  @spec subscribe_queues(pid(), String.t()) ::
          {:ok, %{domain: String.t(), owner: pid() | nil, queues: [map]}} | {:error, :not_found}
  def subscribe_queues(pid, domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain) do
      case queue_facade(:subscribe_queues, [pid, name], {:ok, %{owner: nil, queues: []}}) do
        {:ok, %{owner: owner, queues: rows}} when is_list(rows) ->
          {:ok, %{domain: name, owner: owner, queues: rows}}

        _down ->
          {:ok, %{domain: name, owner: nil, queues: []}}
      end
    end
  end

  @doc "Stop a subscription started by `subscribe_queues/2`."
  @spec unsubscribe_queues(pid(), String.t()) :: :ok
  def unsubscribe_queues(pid, domain) when is_binary(domain) do
    case resolve_domain(domain) do
      {:ok, name} -> queue_facade(:unsubscribe_queues, [pid, name], :ok)
      {:error, _} -> :ok
    end

    :ok
  end

  defp queue_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("queue", fun, args, default) end, default)

  @doc """
  Subscribe `pid` to the registered accounts of a served domain as they change
  (kelescope's `/users` panel) — the model of `subscribe_queues/2`, answered by
  the `auth_db` module (table `subscriber`).

  `domain` is matched the way inbound traffic is — name and aliases,
  case-insensitively — and answered with the **canonical name**, which is also
  the realm of the accounts. Returns
  `{:ok, %{domain: name, owner: owner, subscribers: rows}}`, one
  `%{username, domain, ha1_set}` row per account — **never the HA1 nor any
  secret** — and `pid` then receives `{:kelix_subscribers, domain, {:upsert,
  row}}` and `{:kelix_subscribers, domain, {:remove, aor}}` (`aor` is
  `user@domain`) at each change, no polling needed.

  `owner` is the process holding the subscription — monitor it and re-subscribe on
  `:DOWN`, or a module restart stops the push silently. `owner: nil` with an empty
  list is the answer when the `auth_db` module is not loaded (or has no link to
  its base); `{:error, :down}` when the base did not answer;
  `{:error, :not_found}` for a domain the node does not serve.
  """
  @spec subscribe_subscribers(pid(), String.t()) ::
          {:ok, %{domain: String.t(), owner: pid() | nil, subscribers: [map]}}
          | {:error, :not_found | :down}
  def subscribe_subscribers(pid, domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain) do
      case auth_db_facade(:subscribe_subscribers, [pid, name], :absent) do
        :absent ->
          {:ok, %{domain: name, owner: nil, subscribers: []}}

        {:ok, %{owner: owner, subscribers: rows}} when is_list(rows) ->
          {:ok, %{domain: name, owner: owner, subscribers: rows}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @doc "Stop a subscription started by `subscribe_subscribers/2`."
  @spec unsubscribe_subscribers(pid(), String.t()) :: :ok
  def unsubscribe_subscribers(pid, domain) when is_binary(domain) do
    case resolve_domain(domain) do
      {:ok, name} -> auth_db_facade(:unsubscribe_subscribers, [pid, name], :ok)
      {:error, _} -> :ok
    end

    :ok
  end

  defp auth_db_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("auth_db", fun, args, default) end, default)

  @doc """
  Subscribe `pid` to the conference list as it changes (kelescope's conferencing
  page). Returns the current list;
  `pid` then receives `{:kelix_conferences, {:upsert, conf_row}}` and
  `{:kelix_conferences, {:remove, uid}}`, no polling needed.

  `conf_row` is the row `mcu conference.list` returns. `owner` is the process
  holding the subscription — monitor it and re-subscribe on `:DOWN`, or a module
  restart stops the push silently. `owner: nil` with an empty list is the answer
  when the conferencing module is not loaded: no conference can exist without it,
  so there is nothing to watch and nothing to monitor.
  """
  @spec subscribe_conferences(pid()) :: {:ok, %{owner: pid() | nil, conferences: [map]}}
  def subscribe_conferences(pid),
    do: mcu_facade(:subscribe_conferences, [pid], {:ok, %{owner: nil, conferences: []}})

  @doc "Stop a subscription started by `subscribe_conferences/1`."
  @spec unsubscribe_conferences(pid()) :: :ok
  def unsubscribe_conferences(pid) do
    mcu_facade(:unsubscribe_conferences, [pid], :ok)
    :ok
  end

  @doc """
  Subscribe `pid` to one conference and its roster (an expanded panel). Returns the
  current row and participants; `pid` then receives `{:kelix_conference, uid,
  {:snapshot, %{conference:, participants:}}}` on every change, and
  `{:kelix_conference, uid, :destroyed}` at the end.

  The roster is pushed whole, in admission order — a ringing leg has no `part_id`
  yet, so there is no key a per-participant delta could name.
  """
  @spec subscribe_conference(pid(), String.t()) ::
          {:ok, %{owner: pid(), conference: map, participants: [map]}} | {:error, :not_found}
  def subscribe_conference(pid, uid) when is_binary(uid),
    do: mcu_facade(:subscribe_conference, [pid, uid], {:error, :not_found})

  @doc "Stop a subscription started by `subscribe_conference/2`."
  @spec unsubscribe_conference(pid(), String.t()) :: :ok
  def unsubscribe_conference(pid, uid) when is_binary(uid) do
    mcu_facade(:unsubscribe_conference, [pid, uid], :ok)
    :ok
  end

  @doc """
  Subscribe `pid` to one conference's participant statistics: one
  `{:kelix_conference_stats, uid, sample}` immediately, then one per
  `interval_ms` for as long as the subscription lasts.

  Meant to follow an expanded panel and to be dropped when it collapses: a sweep is
  one RPC per connected leg on the media server's own control channel.
  `{:error, :disabled}` when the module's `stats_interval_ms` is `0`.
  """
  @spec subscribe_conference_stats(pid(), String.t()) ::
          {:ok, %{owner: pid(), interval_ms: pos_integer}}
          | {:error, :not_found | :disabled}
  def subscribe_conference_stats(pid, uid) when is_binary(uid),
    do: mcu_facade(:subscribe_conference_stats, [pid, uid], {:error, :not_found})

  @doc "Stop a subscription started by `subscribe_conference_stats/2`."
  @spec unsubscribe_conference_stats(pid(), String.t()) :: :ok
  def unsubscribe_conference_stats(pid, uid) when is_binary(uid) do
    mcu_facade(:unsubscribe_conference_stats, [pid, uid], :ok)
    :ok
  end

  defp mcu_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("mcu", fun, args, default) end, default)

  @doc """
  Subscribe `pid` to the remote SIP servers of `domain` (kelescope's domain
  screen). Returns the current rows; `pid` then receives
  `{:kelix_sip_servers, domain, {:upsert, row}}`,
  `{:kelix_sip_servers, domain, {:remove, slug}}` and
  `{:kelix_sip_servers, domain, {:alarm, alarm}}`.

  `row` is what `sip_servers server.show` returns. `owner` is the process holding
  the subscription — monitor it and subscribe again on `:DOWN`. `owner: nil` with
  no row is the answer when the module is not loaded.
  """
  @spec subscribe_sip_servers(pid(), String.t()) ::
          {:ok, %{owner: pid() | nil, servers: [map]}} | {:error, :down | :timeout}
  def subscribe_sip_servers(pid, domain) when is_binary(domain),
    do:
      sip_servers_facade(:subscribe_sip_servers, [pid, domain], {:ok, %{owner: nil, servers: []}})

  @doc "Stop a subscription started by `subscribe_sip_servers/2`."
  @spec unsubscribe_sip_servers(pid(), String.t()) :: :ok
  def unsubscribe_sip_servers(pid, domain) when is_binary(domain) do
    sip_servers_facade(:unsubscribe_sip_servers, [pid, domain], :ok)
    :ok
  end

  defp sip_servers_facade(fun, args, default),
    do: safe(fn -> Kelix.ModuleRegistry.facade("sip_servers", fun, args, default) end, default)

  @doc """
  Every served domain and its registrations (`kelictl registration list`), in
  `domains.toml` order.

  **One entry per served domain**, `%{domain, registrations}`, including a domain
  nobody is registered in — "served, empty" and "not served at all" are different
  answers and an operator is usually asking which of the two it is. Registrations
  are keyed per domain in the store (§6.1), so this is the shape they have.
  """
  @spec registrations() :: [map]
  def registrations(), do: Enum.map(domain_names(), &domain_registrations/1)

  @doc """
  One domain's registrations (`kelictl registration list <domain>`).

  `domain` is matched the way inbound traffic is — name **and** aliases,
  case-insensitively — so the host an operator saw on the wire is a valid argument.
  `{:error, :not_found}` if no domain serves that host, which is *not* the same
  answer as a served domain with nothing registered in it.

  Returns the same `%{domain, registrations}` entry `registrations/0` lists, so the
  two views cannot disagree about a field.
  """
  @spec registrations(String.t()) :: {:ok, map} | {:error, :not_found}
  def registrations(domain) when is_binary(domain) do
    with {:ok, name} <- resolve_domain(domain), do: {:ok, domain_registrations(name)}
  end

  @doc """
  One AOR and its bindings (`kelictl registration show <domain> <aor>`).

  An AOR is only unique **within a domain** (§6.1), so the domain is part of the
  address, not a filter on it. `aor` is the user-part, or the full `"user@domain"`
  an operator copied out of a log — in which case its domain part must resolve to
  `domain`, rather than being silently ignored.

  Returns the row `registrations/1` holds for that AOR; `{:error, :not_found}` for
  an unserved domain as much as for an unregistered AOR — neither is something the
  operator can act on, and telling them apart would enumerate the served domains.
  """
  @spec registration(String.t(), String.t()) :: {:ok, map} | {:error, :not_found}
  def registration(domain, aor) when is_binary(domain) and is_binary(aor) do
    with {:ok, name} <- resolve_domain(domain),
         {:ok, user} <- aor_user(aor, name),
         [_ | _] = contacts <- Map.get(registrations_for(name), user, :not_registered) do
      {:ok, registration_row(name, user, contacts)}
    else
      _ -> {:error, :not_found}
    end
  end

  defp domain_registrations(name) do
    %{
      domain: name,
      # sorted: the store is an ETS table, whose enumeration order is arbitrary and
      # would reshuffle the list between two otherwise identical calls
      registrations:
        for(
          {aor, contacts} <- Enum.sort(registrations_for(name)),
          do: registration_row(name, aor, contacts)
        )
    }
  end

  defp registration_row(domain, aor, contacts),
    do: %{domain: domain, aor: aor, contacts: Enum.map(contacts, &render_contact/1)}

  @doc """
  The served domains and their properties (`kelictl domain list`), in
  `domains.toml` order — which is significant, the dial-plan is first-match-wins.

  Each row is what `domain/1` returns for that domain: the configured properties
  plus the live counters (active calls, registrations), so the list and the detail
  view never disagree about a field.
  """
  @spec domains() :: [map]
  def domains() do
    snapshot = current_domains()
    active = active_calls()
    loaded = loaded_scripts()

    Enum.map(snapshot.domains, &describe_domain(&1, active, loaded))
  end

  @doc """
  One domain and its properties (`kelictl domain show <domain>`). `name` is
  matched the way inbound traffic is — against the domain name *and* its aliases,
  case-insensitively — so `show` answers for whatever host an operator saw on the
  wire. `{:error, :not_found}` if no domain serves that host.

  The returned map is the configuration (`aliases`, `max_calls`, the enabled
  functions with their scripts and tuning, the ordered dial-plan) plus the live
  counters for that domain.
  """
  @spec domain(String.t()) :: {:ok, map} | {:error, :not_found}
  def domain(name) when is_binary(name) do
    snapshot = current_domains()

    case Kelix.Domains.lookup(snapshot, name) do
      nil ->
        {:error, :not_found}

      d ->
        # the version an edit passes as `--version` to fail if the domains move first
        {:ok,
         d
         |> describe_domain(active_calls(), loaded_scripts())
         |> Map.put(:version, snapshot.version)}
    end
  end

  # A domain as both frontals show it. `function_enabled?/2` is asked rather than
  # re-derived here: "a function block present = enabled" is the router's reading
  # of domains.toml, and the operator must be told exactly what the router will do.
  # `loaded` is passed in, not read here: `domains/0` renders every domain from one
  # snapshot of the registry, so the list cannot show two domains disagreeing about
  # the same script — and it is one call, not one per domain.
  defp describe_domain(%Kelix.Domain{} = d, active, loaded) do
    %{
      name: d.name,
      aliases: d.aliases,
      max_calls: d.max_calls,
      functions:
        for(
          f <- [:registrar, :calls, :presence, :chat],
          Kelix.Router.function_enabled?(d, f),
          do: f
        ),
      registrar: with_module(d.registrar, loaded),
      presence: Enum.map(d.presence, &render_presence_block(&1, loaded)),
      dial_plan: Enum.map(d.dial_plan, &render_rule(&1, loaded)),
      chat: Enum.map(d.chat, &render_rule(&1, loaded)),
      options: Enum.map(d.options, &render_rule(&1, loaded)),
      options_keepalive:
        d.options_keepalive && with_module(%{script: d.options_keepalive}, loaded),
      active_calls: Map.get(active, d.name, 0),
      registrations: map_size(registrations_for(d.name))
    }
  end

  # The script → module mapping, alongside every script name this view shows. The
  # file name is what the operator configured; the module is what the BEAM runs, and
  # the two are only related by the script's own `defmodule`. Printing both is how a
  # routing surprise ("this DID answers with the wrong scenario") is read off the
  # config instead of off the media.
  defp loaded_scripts(), do: safe(fn -> Kelix.ScriptRegistry.loaded() end, %{})

  # nil (function disabled) and a never-loaded script both stay as they were: a
  # module is added only when the registry actually holds one.
  defp with_module(nil, _loaded), do: nil

  defp with_module(%{script: script} = cfg, loaded) do
    case Map.get(loaded, script) do
      # `stale` is added only when it is one — a `stale=false` on every line is noise,
      # and its absence already means "the module matches the file".
      %{module: mod, version: v, stale: stale} ->
        cfg
        |> Map.merge(%{module: inspect(mod), version: v})
        |> then(&if stale, do: Map.put(&1, :stale, stale), else: &1)

      nil ->
        cfg
    end
  end

  defp with_module(cfg, _loaded), do: cfg

  # One entry per event package the domain serves. The two methods are shown apart
  # because they are routed apart: an operator reading "SUBSCRIBE goes here,
  # PUBLISH goes there" off this view is reading the router's own decision.
  # `subscribe` is a rule list, rendered as the dial-plan is: first match wins.
  # `publish` absent = the package is subscribed to and published by nothing (405).
  defp render_presence_block(%Kelix.PresenceBlock{} = block, loaded) do
    %{
      event_package: block.event_package,
      subscribe: Enum.map(block.subscribe, &render_rule(&1, loaded)),
      publish: block.publish && with_module(%{script: block.publish}, loaded)
    }
  end

  defp render_rule(%Kelix.DialRule{default?: true} = rule, loaded),
    do: rule |> rule_view(%{pattern: nil, default: true}) |> with_module(loaded)

  defp render_rule(%Kelix.DialRule{raw: raw} = rule, loaded),
    do: rule |> rule_view(%{pattern: raw, default: false}) |> with_module(loaded)

  # A chat rule's `idle_timeout` is shown as parsed, the default included: the
  # operator reads how long a conversation lasts silent, not what the file says.
  # A call rule has none, and no key rather than a `nil` on every line.
  defp rule_view(%Kelix.DialRule{script: script, idle_timeout: nil}, view),
    do: Map.put(view, :script, script)

  defp rule_view(%Kelix.DialRule{script: script, idle_timeout: idle}, view),
    do: Map.merge(view, %{script: script, idle_timeout: idle})

  @doc """
  The media servers of the pool and their state (`kelictl mediaserver list`), in
  `config.toml` order — which is significant, the pool is round-robin.

  Each row is what `mediaserver/1` returns for that entry, so the list and the
  detail view never disagree about a field.
  """
  @spec mediaservers() :: [map]
  def mediaservers() do
    modules = loaded_modules()

    Enum.map(pool_entries(), &describe_mediaserver(&1, modules))
  end

  @doc """
  One media server and its state (`kelictl mediaserver show <name>`), by its
  `[mediaserver.pool.<name>]` name. `{:error, :not_found}` if the pool has no such
  entry — the pool is the node's only declaration of a media server (§9).
  """
  @spec mediaserver(String.t()) :: {:ok, map} | {:error, :not_found}
  def mediaserver(name) when is_binary(name) do
    case Enum.find(pool_entries(), &(&1.name == name)) do
      nil -> {:error, :not_found}
      entry -> {:ok, describe_mediaserver(entry, loaded_modules())}
    end
  end

  # The configured entry (name/adapter/url), the operator switch (`enabled`), the
  # pool's own probe (`healthy`), what the SERVER says about itself (`server`),
  # and what each module driving media servers says about this one.
  #
  # `server` is the decoded `/status/general` body, exactly as the media server
  # answered it — version, real codec capabilities per direction, encryption,
  # addressing profiles, load. `:unknown` on a server that does not describe
  # itself. It is deliberately NOT reshaped here: a controller-side rewriting of
  # a capability list is a copy, and a copy drifts.
  #
  # The addressing profiles are read from that body and from nowhere else, even
  # though the pool keeps its own copy for selection: showing two separately
  # cached readings of one table would let the view contradict itself.
  defp describe_mediaserver(entry, modules) do
    %{
      name: entry.name,
      module: entry.module,
      url: entry.url,
      enabled: entry.enabled,
      healthy: Map.get(entry, :healthy, true),
      server: Map.get(entry, :server_status, :unknown),
      modules: module_mediaserver_views(modules, entry.name)
    }
  end

  # `healthy` is the pool's probe of the point-to-point adapter's channel; the mcu
  # module holds a *different* channel to the same server and has its own view of it
  # (§9). A server can be up on one and down on the other, so both are reported.
  # Generic: a module exporting `mediaserver/1` contributes an entry, one that does
  # not is simply absent — the core names no module here.
  defp module_mediaserver_views(modules, name) do
    for m <- modules,
        {:ok, view} <- [Kelix.ModuleRegistry.facade(m, :mediaserver, [name], :error)],
        is_map(view),
        into: %{},
        do: {m, printable(view)}
  end

  # A module's view keeps its own shape — minus the values that mean nothing outside
  # the node (the pid of its control channel, a monitor ref): both frontals render
  # this, and neither a CLI line nor a JSON body has any use for `#PID<0.123.0>`.
  defp printable(view), do: for({k, v} <- view, printable?(v), into: %{}, do: {k, v})

  defp printable?(v), do: not (is_pid(v) or is_reference(v) or is_port(v) or is_function(v))

  defp pool_entries(), do: safe(fn -> Kelix.MediaPool.status() end, [])

  defp loaded_modules(), do: Map.keys(safe(fn -> Kelix.ModuleRegistry.all() end, %{}))

  defp current_domains(), do: safe(fn -> Kelix.Domains.current() end, %Kelix.Domains{})

  defp active_calls() do
    safe(fn -> Map.get(Kelix.InstancePool.stats(), :per_domain, %{}) end, %{})
  end

  # ── write verbs ───────────────────────────────────────────────────────────────

  @doc """
  Remove a registration (`kelictl registration remove <domain> <aor> [contact]`).

  `domain` and `aor` are read exactly as `registration/2` reads them; `contact` is a
  contact-URI string, or `:all` to drop the whole AOR. `:ok` if anything was
  removed, else `:notfound` — including for an unserved domain, since nothing was
  removed either way.

  Dropping a binding is destructive and per-domain by nature: there is deliberately
  no form that removes `"alice"` from *every* domain at once.

  When the presence module is loaded it is told, as the registrar script tells it
  of every other change: this removal goes through no script, and a subscriber
  shown open because of the dropped binding would otherwise stay open.
  """
  @spec unregister(String.t(), String.t(), String.t() | :all) :: :ok | :notfound
  def unregister(domain, aor, contact \\ :all) do
    with {:ok, name} <- resolve_domain(domain),
         {:ok, user} <- aor_user(aor, name) do
      # via the registry: the registrar is a loadable module, absent from the core
      case Kelix.ModuleRegistry.facade("registrar", :remove, [name, user, contact], :notfound) do
        :ok ->
          Kelix.ModuleRegistry.facade("presence", :registration_changed, [name, user], :ok)
          :ok

        other ->
          other
      end
    else
      _ -> :notfound
    end
  end

  @doc """
  Same as `unregister/3`, but `admin` identifies who asked for it — kelescope
  confirms this action and requires a name before sending it, traced here in
  this node's own logs
  rather than merely returned to the caller.
  """
  @spec unregister(String.t(), String.t(), String.t() | :all, String.t() | nil) ::
          :ok | :notfound
  def unregister(domain, aor, contact, admin) do
    result = unregister(domain, aor, contact)

    Logger.info(
      module: __MODULE__,
      message:
        "unregister #{domain}/#{aor} contact=#{inspect(contact)} " <>
          "by admin=#{admin || "unknown"}: #{inspect(result)}"
    )

    result
  end

  @doc """
  Run `script` on `domain` now, with no SIP request behind it (`kelictl run`,
  `POST /scripts/:name/run`): a call the node places on demand, a test, a job.

  The script is the domain's like any other — resolved in `script_dir`, loaded and
  contract-checked by `Kelix.ScriptRegistry`, counted in the domain's `max_calls` —
  and it runs with the overrides a routed instance gets (its `domain`, the media
  server the pool selected). It differs in one way: nothing asked it anything, so it
  has no dialog and no inbound request. What it was asked to do is `args`, a map that
  reaches its appdata as `:run_args` — string keys, as JSON delivers them.

  `script` is a **name**, never a path: running whatever file a caller points at is
  not something an API should offer, even an authenticated one. Returns
  `{:ok, %{id: id}}` (the `kelictl stop` / monitor handle), `{:error, :not_found}`
  for an unknown domain, `{:error, :bad_script_name}`, `{:error, {:script, reason}}`
  for a script that does not load, or `{:error, {:rejected, code, reason}}` from the
  quotas.
  """
  @spec run_script(String.t(), String.t(), map) ::
          {:ok, %{id: pos_integer}}
          | {:error,
             :not_found
             | :bad_script_name
             | {:script, term}
             | {:rejected, integer, String.t()}}
  def run_script(script, domain, args \\ %{})
      when is_binary(script) and is_binary(domain) and is_map(args) do
    snapshot = current_domains()

    with :ok <- script_name(script),
         %Kelix.Domain{} = d <- Kelix.Domains.lookup(snapshot, domain) || {:error, :not_found},
         {:ok, _module} <- loadable(script) do
      route = %{
        domain: d.name,
        function: :run,
        script: script,
        max_calls: d.max_calls,
        version: snapshot.version
      }

      overrides =
        case Kelix.Router.media_override() do
          nil -> [domain: d.name]
          cfg -> [domain: d.name, mediaserver_instance: cfg]
        end

      case Kelix.InstancePool.launch(route, args, overrides) do
        {:ok, %{id: id}} ->
          Logger.info(
            module: __MODULE__,
            message: "run_script #{script} on #{d.name}: instance #{id}, args #{inspect(args)}"
          )

          {:ok, %{id: id}}

        {:reject, code, reason} ->
          {:error, {:rejected, code, reason}}
      end
    end
  end

  defp script_name(name) do
    if name != "" and Path.basename(name) == name and not String.starts_with?(name, "."),
      do: :ok,
      else: {:error, :bad_script_name}
  end

  defp loadable(script) do
    case Kelix.ScriptRegistry.current(script) do
      {:ok, module} -> {:ok, module}
      {:error, reason} -> {:error, {:script, reason}}
    end
  end

  @doc "Cooperatively shut down one scenario by id (`kelictl stop <id>`)."
  @spec shutdown_scenario(pos_integer) :: :ok | {:error, :not_found}
  def shutdown_scenario(id) when is_integer(id), do: Kelix.InstancePool.shutdown(id)

  @doc """
  Same as `shutdown_scenario/1`, but `admin` identifies who asked for it —
  kelescope confirms this action and requires a name before sending it, traced
  here in this node's own logs rather than merely returned to the caller.
  """
  @spec shutdown_scenario(pos_integer, String.t() | nil) :: :ok | {:error, :not_found}
  def shutdown_scenario(id, admin) when is_integer(id) do
    result = shutdown_scenario(id)

    Logger.info(
      module: __MODULE__,
      message: "shutdown_scenario #{id} by admin=#{admin || "unknown"}: #{inspect(result)}"
    )

    result
  end

  @doc """
  Turn the journal of a running scenario on, or write it out now
  (`kelictl debug <id> on|off`).

  `:on` takes effect at once, in the middle of whatever the scenario is waiting
  for: the journal starts there, the SIP dialogs already open included, and is
  kept by `Kelix.Traces` when the scenario ends. `:off` writes it immediately,
  and the scenario goes on untraced. A scenario busy outside a wait sees the
  request at its next one; the monitor row's `traced` says when it took it.

  A scenario has **one** journal: FSL starts none again after `:off`, so `:on`
  for an instance whose journal is already kept answers
  `{:error, :journal_written}` rather than an `:ok` that would do nothing.
  """
  @spec debug_scenario(pos_integer, :on | :off) ::
          :ok | {:error, :not_found} | {:error, :journal_written}
  def debug_scenario(id, :on) when is_integer(id) do
    if safe(fn -> Kelix.Traces.has?(id) end, false),
      do: {:error, :journal_written},
      else: Kelix.InstancePool.journal(id, :on)
  end

  def debug_scenario(id, :off) when is_integer(id), do: Kelix.InstancePool.journal(id, :off)

  @doc "Same as `debug_scenario/2`, logging who asked (`admin`), like `shutdown_scenario/2`."
  @spec debug_scenario(pos_integer, :on | :off, String.t() | nil) ::
          :ok | {:error, :not_found} | {:error, :journal_written}
  def debug_scenario(id, op, admin) when is_integer(id) do
    result = debug_scenario(id, op)

    Logger.info(
      module: __MODULE__,
      message: "debug_scenario #{id} #{op} by admin=#{admin || "unknown"}: #{inspect(result)}"
    )

    result
  end

  @doc """
  The journals kept in memory (`kelictl debug list`), oldest first, as
  summaries: instance id, scenario, domain, script, when written and until when
  kept, whether the instance still runs, SIP messages, size.
  """
  @spec traces() :: [map]
  def traces(), do: safe(fn -> Kelix.Traces.list() end, [])

  @doc """
  The journal of instance `id` (`kelictl debug show <id>`, kelescope's popup):
  its summary plus `meta` and `events`, **unrendered** — the `FSL.Journal`
  events, SIP messages with their text. The reader draws it.
  """
  @spec trace(pos_integer) :: {:ok, map} | {:error, :not_found}
  def trace(id) when is_integer(id),
    do: safe(fn -> Kelix.Traces.get(id) end, {:error, :not_found})

  @doc """
  Subscribe `pid` to the kept journals (kelescope's panel), on the model of
  `subscribe_monitor/1`: returns `%{limits: …, traces: [summary]}`, then `pid`
  receives `{:kelix_traces, {:upsert, summary}}` when a journal is kept and when
  its instance ends, and `{:kelix_traces, {:remove, id}}` when it expires or is
  evicted. `pid` may be on another node; a dead subscriber is dropped.
  """
  @spec subscribe_traces(pid) :: map
  def subscribe_traces(pid),
    do: safe(fn -> Kelix.Traces.subscribe(pid) end, %{limits: %{}, traces: []})

  @doc "Stop a subscription started by `subscribe_traces/1`."
  @spec unsubscribe_traces(pid) :: :ok
  def unsubscribe_traces(pid), do: safe(fn -> Kelix.Traces.unsubscribe(pid) end, :ok)

  # ── debug triggers (debug-triggers-plan.md) ──────────────────────────────────

  @doc """
  The debug triggers of the node (`kelictl debug trigger list`), the one ending
  first first, or those of one domain. Each rule carries `remaining` / `total`
  runs and `seconds_left`.
  """
  @spec debug_triggers(String.t() | nil) :: [map]
  def debug_triggers(domain \\ nil) do
    rules = safe(fn -> Kelix.DebugTriggers.list() end, [])
    if domain, do: Enum.filter(rules, &(&1.domain == domain)), else: rules
  end

  @doc "The debug trigger of `script` on `domain` (`kelictl debug trigger show`)."
  @spec debug_trigger(String.t(), String.t()) :: {:ok, map} | {:error, :not_found}
  def debug_trigger(domain, script),
    do: safe(fn -> Kelix.DebugTriggers.get(domain, script) end, {:error, :not_found})

  @doc """
  Set the debug trigger of `script` on `domain`, replacing any
  (`kelictl debug trigger set`, `PUT /debug/triggers/…`, kelescope).

  `attrs` is what a frontal received, string or atom keys:

  - `count` — the runs to journal, an integer or its text;
  - `duration` — `"30m"`, `"2h"`, `"7d"`, `"3mo"`, or seconds;
  - at most one filter, either flat (`caller`, `callee`, `source`, what a
    command line gives) or as a `filter` map (what JSON gives).

  `opts`: `:actor`, who asked, recorded as `created_by`. Answers the rule, or
  `{:error, reason}` — `debug_trigger_error/1` says it in words.
  """
  @spec set_debug_trigger(String.t(), String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def set_debug_trigger(domain, script, attrs, opts \\ []) when is_map(attrs) do
    attrs = Map.new(attrs, fn {k, v} -> {to_string(k), v} end)

    with :ok <- known_trigger_keys(attrs),
         {:ok, count} <- trigger_count(Map.get(attrs, "count")),
         {:ok, filter} <- trigger_filter(attrs) do
      spec = %{count: count, duration: Map.get(attrs, "duration"), filter: filter}

      safe(
        fn -> Kelix.DebugTriggers.set(domain, script, spec, opts[:actor]) end,
        {:error, :unavailable}
      )
    end
  end

  @doc "Remove the debug trigger of `script` on `domain`. `opts`: `:actor`."
  @spec remove_debug_trigger(String.t(), String.t(), keyword) :: :ok | {:error, term}
  def remove_debug_trigger(domain, script, opts \\ []),
    do:
      safe(
        fn -> Kelix.DebugTriggers.remove(domain, script, opts[:actor]) end,
        {:error, :unavailable}
      )

  @doc """
  The scripts `domain` serves (its canonical name) — what a debug trigger can be
  set on, and what `kelictl` completes. `{:error, :not_found}` for no such domain.
  """
  @spec domain_scripts(String.t()) :: {:ok, [String.t()]} | {:error, :not_found}
  def domain_scripts(domain) do
    case safe(fn -> Kelix.Domains.scripts_of(current_domains(), domain) end, nil) do
      nil -> {:error, :not_found}
      scripts -> {:ok, scripts}
    end
  end

  @doc """
  Subscribe `pid` to the debug triggers (kelescope), on the model of
  `subscribe_traces/1`: returns `%{rules: […]}`, then `pid` receives
  `{:kelix_debug_triggers, {:upsert, rule}}` on every set and counted run, and
  `{:kelix_debug_triggers, {:remove, {domain, script}, reason}}` when a rule ends
  (`:exhausted`, `:expired`, `:removed`, `:orphan`).
  """
  @spec subscribe_debug_triggers(pid) :: map
  def subscribe_debug_triggers(pid),
    do: safe(fn -> Kelix.DebugTriggers.subscribe(pid) end, %{rules: []})

  @doc "Stop a subscription started by `subscribe_debug_triggers/1`."
  @spec unsubscribe_debug_triggers(pid) :: :ok
  def unsubscribe_debug_triggers(pid),
    do: safe(fn -> Kelix.DebugTriggers.unsubscribe(pid) end, :ok)

  @doc """
  A refused debug trigger in words, and the class of the refusal — `:not_found`,
  `:invalid` or `:unavailable` — which each frontal maps to its own status (404 /
  400 / 503, exit 3 / 2 / 5).
  """
  @spec debug_trigger_error(term) :: {:not_found | :invalid | :unavailable, String.t()}
  def debug_trigger_error(:not_found), do: {:not_found, "no debug trigger on this script"}
  def debug_trigger_error({:unknown_domain, d}), do: {:not_found, "no domain #{d}"}

  def debug_trigger_error({:unknown_script, s}),
    do: {:not_found, "the domain serves no script #{s}"}

  def debug_trigger_error({:bad_count, n, max}),
    do:
      {:invalid,
       "count must be an integer from 1 to #{max} ([debug] max_traces), not #{inspect(n)}"}

  def debug_trigger_error({:bad_duration, d}),
    do:
      {:invalid,
       "duration must be N followed by m, h, d or mo (a month is 30 days), " <>
         "12 months at most, not #{inspect(d)}"}

  def debug_trigger_error({:bad_filter, f}),
    do:
      {:invalid,
       "at most one filter: caller=<user>, callee=<user> or source=<ip>[/len], " <>
         "not #{inspect(f)}"}

  def debug_trigger_error({:unknown_key, k}),
    do: {:invalid, "unknown argument #{k} — count, duration, caller, callee, source"}

  def debug_trigger_error({:write_failed, %{path: p, reason: r}}),
    do: {:unavailable, "cannot write #{p}: #{inspect(r)}"}

  def debug_trigger_error(:domains_unavailable),
    do: {:unavailable, "the domain configuration did not answer"}

  def debug_trigger_error(:unavailable),
    do: {:unavailable, "the debug trigger store is not running"}

  def debug_trigger_error(other), do: {:unavailable, inspect(other)}

  @trigger_keys ~w(count duration caller callee source filter)

  defp known_trigger_keys(attrs) do
    case Enum.find(Map.keys(attrs), &(&1 not in @trigger_keys)) do
      nil -> :ok
      key -> {:error, {:unknown_key, key}}
    end
  end

  defp trigger_count(n) when is_integer(n), do: {:ok, n}

  defp trigger_count(text) when is_binary(text) do
    case Integer.parse(String.trim(text)) do
      {n, ""} -> {:ok, n}
      _ -> {:ok, text}
    end
  end

  # Missing or of another type: the store refuses it, with the bound in the reason.
  defp trigger_count(other), do: {:ok, other}

  # Flat keys and a `filter` map are two spellings of one filter, never both.
  defp trigger_filter(attrs) do
    flat = Map.take(attrs, ~w(caller callee source))

    case {flat, Map.get(attrs, "filter")} do
      {flat, nil} when flat == %{} -> {:ok, nil}
      {flat, nil} -> {:ok, flat}
      {flat, %{} = filter} when flat == %{} -> {:ok, filter}
      {flat, filter} -> {:error, {:bad_filter, Map.put(flat, "filter", filter)}}
    end
  end

  @doc """
  Reload one or more scenario scripts by name (`kelictl reload-script <name…>`).
  Returns `%{name => :ok | {:error, reason}}`. `notify?` is accepted for parity
  with the spec (in-progress-instance notification is a roadmap refinement).
  """
  @spec reload_script([String.t()], boolean) :: %{optional(String.t()) => :ok | {:error, term}}
  def reload_script(names, _notify? \\ false) when is_list(names) do
    Map.new(names, fn name -> {name, Kelix.ScriptRegistry.reload(name)} end)
  end

  @doc """
  Hot-reload `domains.toml` (`kelictl domain reload-all`). Path from the boot env.

  `check_scripts: true`: the new config is only accepted if every script it refers
  to passes the §5.3 load-time contract (present, compiling, shutdown-aware, its
  declared modules loaded), and a script edited on disk is recompiled as part of it.
  Answering `:ok` on a config whose scripts cannot run is what left the operator to
  discover it on the first call routed there.
  """
  @spec reload_domains() :: :ok | {:error, term}
  def reload_domains() do
    case Application.get_env(:kelixip, :domains_path) do
      nil ->
        {:error, :no_domains_path}

      path ->
        before = domain_names()

        with :ok <- Kelix.Domains.reload(path, check_scripts: true) do
          # A domain the file no longer has ends as `delete_domain/2` ends it.
          version = current_domains().version

          for name <- before -- domain_names() do
            ended = end_domain(name, nil, version)
            log_domain_write("reload removed", name, nil, version, ended)
          end

          # a freshly enabled domain may need a module nobody installed (§8.3)
          Kelix.ModuleSupervisor.warn_missing_function_modules()
        end
    end
  end

  @doc """
  Create a domain (`kelictl domain create`, `POST /domains`) and write it to
  `domains.toml` (`docs/design/dynamic-domains-plan.md`). `attrs`: `aliases` (a
  list, or comma-separated) and `max_calls`. The domain serves no function until
  one is added. The registrations and published states a domain of that name may
  have left are purged first.

  `opts`, for this function and every domain edit below: `:actor`, who asked
  (logged), and `:version`, the snapshot version the command was read against —
  if the domains changed since, the write answers `:conflict`. Without it, the
  command applies to the domains as they are when it runs.

  `{:ok, %{name, version}}`, or `{:error, reason}` with nothing applied: `:exists`
  (a domain already serves that name), `{:invalid, message}`, `{:scripts,
  message}`, `:conflict`, `:file_changed` (the file was edited by hand and not
  reloaded), `{:read_only, info}` (path, reason, user), `{:write_failed, info}`,
  `:no_domains_path`. The edits answer the same, `:not_found` instead of
  `:exists` for a domain, alias, block, package or rule number that does not
  exist, and `:exists` for an alias or package the domain already has.
  """
  @spec create_domain(String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def create_domain(name, attrs \\ %{}, opts \\ []) when is_binary(name) and is_map(attrs) do
    snapshot = current_domains()

    with {:ok, path} <- domains_path(),
         false <- Map.has_key?(snapshot.index, String.downcase(name)) && {:error, :exists},
         {:ok, table} <- Kelix.Domains.Edit.new(name, attrs) do
      purge_domain(name)
      write_domain(table, "create", path, snapshot, opts)
    end
  end

  @doc "Change a domain's own keys (`domain <d> set`): `max_calls`, `none` removes it."
  @spec set_domain(String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def set_domain(name, attrs, opts \\ []), do: edit_domain(name, {:set, attrs}, opts)

  @doc "Add an alias to a domain (`domain <d> alias add <host>`)."
  @spec add_alias(String.t(), String.t(), keyword) :: {:ok, map} | {:error, term}
  def add_alias(name, host, opts \\ []), do: edit_domain(name, {:alias_add, host}, opts)

  @doc "Remove an alias from a domain (`domain <d> alias remove <host>`)."
  @spec remove_alias(String.t(), String.t(), keyword) :: {:ok, map} | {:error, term}
  def remove_alias(name, host, opts \\ []), do: edit_domain(name, {:alias_remove, host}, opts)

  @doc """
  Create or change the registrar block (`domain <d> registrar set`): `script`,
  `default_expires`, `min_expires`, `keepalive_period`. Only the keys given change;
  `none` removes an optional one. A new block needs `script`.
  """
  @spec set_registrar(String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def set_registrar(name, attrs, opts \\ []), do: edit_domain(name, {:registrar_set, attrs}, opts)

  @doc "Remove the registrar block (`domain <d> registrar remove`)."
  @spec remove_registrar(String.t(), keyword) :: {:ok, map} | {:error, term}
  def remove_registrar(name, opts \\ []), do: edit_domain(name, :registrar_remove, opts)

  @doc "Serve an event package (`domain <d> presence add <package>`): `subscribe`, `publish`."
  @spec add_presence(String.t(), String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def add_presence(name, package, attrs, opts \\ []),
    do: edit_domain(name, {:presence_add, package, attrs}, opts)

  @doc """
  Change an event package (`domain <d> presence set <package>`). `subscribe`
  replaces the SUBSCRIBE rules with one catch-all script; `publish=none` removes the
  PUBLISH script.
  """
  @spec set_presence(String.t(), String.t(), map, keyword) :: {:ok, map} | {:error, term}
  def set_presence(name, package, attrs, opts \\ []),
    do: edit_domain(name, {:presence_set, package, attrs}, opts)

  @doc "Stop serving an event package (`domain <d> presence remove <package>`)."
  @spec remove_presence(String.t(), String.t(), keyword) :: {:ok, map} | {:error, term}
  def remove_presence(name, package, opts \\ []),
    do: edit_domain(name, {:presence_remove, package}, opts)

  @doc """
  Add a rule to an ordered list (`domain <d> call|chat|options add`, `domain <d>
  presence <package> subscribe add`). `list` is `:call`, `:chat`, `:options` or
  `{:subscribe, package}`; `rule` a pattern or `"default"`. `attrs`: `script`,
  `idle_timeout` for chat, and `at`, the number the rule takes — by default, just
  before the catch-all. The answer carries `at`.
  """
  @spec add_rule(String.t(), Kelix.Domains.Edit.list_name(), String.t(), map, keyword) ::
          {:ok, map} | {:error, term}
  def add_rule(name, list, rule, attrs, opts \\ []),
    do: edit_domain(name, {:rule_add, list, rule, attrs}, opts)

  @doc "Change rule `n` of a list: `pattern` (or `default`), `script`, `idle_timeout` for chat."
  @spec update_rule(String.t(), Kelix.Domains.Edit.list_name(), term, map, keyword) ::
          {:ok, map} | {:error, term}
  def update_rule(name, list, n, attrs, opts \\ []),
    do: edit_domain(name, {:rule_update, list, n, attrs}, opts)

  @doc "Move rule `n` of a list so that it becomes rule `to`."
  @spec move_rule(String.t(), Kelix.Domains.Edit.list_name(), term, term, keyword) ::
          {:ok, map} | {:error, term}
  def move_rule(name, list, n, to, opts \\ []),
    do: edit_domain(name, {:rule_move, list, n, to}, opts)

  @doc "Remove rule `n` of a list."
  @spec remove_rule(String.t(), Kelix.Domains.Edit.list_name(), term, keyword) ::
          {:ok, map} | {:error, term}
  def remove_rule(name, list, n, opts \\ []),
    do: edit_domain(name, {:rule_remove, list, n}, opts)

  @doc "Set the script answering an OPTIONS to the domain itself (`domain <d> options keepalive set`)."
  @spec set_keepalive(String.t(), String.t(), keyword) :: {:ok, map} | {:error, term}
  def set_keepalive(name, script, opts \\ []),
    do: edit_domain(name, {:keepalive_set, script}, opts)

  @doc "Remove the keepalive OPTIONS script (`domain <d> options keepalive remove`)."
  @spec remove_keepalive(String.t(), keyword) :: {:ok, map} | {:error, term}
  def remove_keepalive(name, opts \\ []), do: edit_domain(name, :keepalive_remove, opts)

  @doc """
  Delete one domain (`kelictl domain delete`, `DELETE /domains/:name`), by its
  canonical name, and write `domains.toml` without it.

  Never refused because the domain is in use. Once the snapshot without it is
  swapped in, every scenario of the domain is asked to stop, as `kelictl stop`
  asks, and the registrations and published states of the domain are purged. It
  does not wait for the scenarios to end.

  Same `opts` and refusals as `create_domain/3`, plus `{:error, :not_found}`.
  `{:ok, %{name, version, stopped, purged}}`: `stopped` counts the scenarios asked
  to stop, `purged` says per module what its purge did — `{:ok, count}`,
  `:not_loaded`, or `{:error, reason}` for a module that failed; the domain is
  deleted either way.
  """
  @spec delete_domain(String.t(), keyword) :: {:ok, map} | {:error, term}
  def delete_domain(name, opts \\ []) when is_binary(name) do
    with {:ok, path} <- domains_path(),
         canonical when is_binary(canonical) <-
           Enum.find(domain_names(), &same_name?(&1, name)) || {:error, :not_found},
         {:ok, snapshot} <-
           Kelix.Domains.delete_domain(canonical, write_opts(path, opts, check_scripts: false)) do
      ended = end_domain(canonical, opts[:actor], snapshot.version)
      log_domain_write("delete", canonical, opts[:actor], snapshot.version, ended)
      Kelix.ModuleSupervisor.warn_missing_function_modules()
      {:ok, Map.merge(%{name: canonical, version: snapshot.version}, ended)}
    end
  end

  # A domain is named by its canonical name here, never an alias: an edit is about
  # the domain as the file holds it.
  defp edit_domain(name, command, opts) when is_binary(name) do
    snapshot = current_domains()

    with {:ok, path} <- domains_path(),
         %{} = table <-
           Enum.find(Map.get(snapshot.source, "domain", []), &same_name?(&1["name"], name)) ||
             {:error, :not_found},
         {:ok, changed} <- Kelix.Domains.Edit.change(table, command),
         {:ok, written} <- write_domain(changed, command_label(command), path, snapshot, opts) do
      {:ok, Map.merge(written, rule_position(command, table, changed))}
    end
  end

  defp write_domain(table, what, path, snapshot, opts) do
    version = Keyword.get(opts, :version) || snapshot.version

    with {:ok, written} <- Kelix.Domains.put_domain(table, path: path, version: version) do
      log_domain_write(what, table["name"], opts[:actor], written.version, nil)
      Kelix.ModuleSupervisor.warn_missing_function_modules()
      {:ok, %{name: table["name"], version: written.version}}
    end
  end

  # The number a rule took when it was added, for the operator to address it next.
  defp rule_position({:rule_add, list, _rule, _attrs}, before, changed) do
    new = Kelix.Domains.Edit.rules(changed, list)
    old = Kelix.Domains.Edit.rules(before, list)
    at = Enum.find_index(Enum.zip(new, old ++ [nil]), fn {n, o} -> n != o end)
    %{at: (at || length(old)) + 1}
  end

  defp rule_position(_command, _before, _changed), do: %{}

  defp command_label({:set, _}), do: "set"
  defp command_label({:alias_add, host}), do: "alias add #{host}"
  defp command_label({:alias_remove, host}), do: "alias remove #{host}"
  defp command_label({:registrar_set, _}), do: "registrar set"
  defp command_label(:registrar_remove), do: "registrar remove"
  defp command_label({:presence_add, p, _}), do: "presence add #{p}"
  defp command_label({:presence_set, p, _}), do: "presence set #{p}"
  defp command_label({:presence_remove, p}), do: "presence remove #{p}"
  defp command_label({:rule_add, l, rule, _}), do: "#{list_label(l)} add #{rule}"
  defp command_label({:rule_update, l, n, _}), do: "#{list_label(l)} update #{n}"
  defp command_label({:rule_move, l, n, to}), do: "#{list_label(l)} move #{n} to #{to}"
  defp command_label({:rule_remove, l, n}), do: "#{list_label(l)} remove #{n}"
  defp command_label({:keepalive_set, _}), do: "options keepalive set"
  defp command_label(:keepalive_remove), do: "options keepalive remove"

  defp list_label({:subscribe, package}), do: "presence #{package} subscribe"
  defp list_label(list), do: Atom.to_string(list)

  defp domains_path() do
    case Application.get_env(:kelixip, :domains_path) do
      nil -> {:error, :no_domains_path}
      path -> {:ok, path}
    end
  end

  defp write_opts(path, opts, extra),
    do: [path: path, version: opts[:version]] ++ extra

  defp same_name?(a, b) when is_binary(a) and is_binary(b),
    do: String.downcase(a) == String.downcase(b)

  defp same_name?(_a, _b), do: false

  # Steps 2 and 3 of a delete, once the snapshot without `name` is in place.
  defp end_domain(name, actor, version) do
    stopped =
      safe(
        fn -> Kelix.InstancePool.shutdown_domain(name, {:domain_deleted, actor}, version) end,
        0
      )

    %{stopped: stopped, purged: purge_domain(name)}
  end

  defp purge_domain(name) do
    Map.new(["registrar", "presence", "queue"], fn module ->
      {module, Kelix.ModuleRegistry.facade(module, :purge_domain, [name], :not_loaded)}
    end)
  end

  defp log_domain_write(what, name, actor, version, ended) do
    tail =
      case ended do
        nil ->
          ""

        %{stopped: n, purged: purged} ->
          ", #{n} scenario(s) asked to stop, purge " <>
            Enum.map_join(purged, " ", fn {m, r} -> "#{m}=#{inspect(r)}" end)
      end

    Logger.info(
      module: __MODULE__,
      message: "domain #{what} #{name} by admin=#{actor || "unknown"}: v#{version}#{tail}"
    )
  end

  @doc """
  Reload **everything that can be reloaded without a restart** (`kelictl reload-all`,
  and `systemctl reload kelixip`, which runs the same thing).

  In order, and stopping at the first refusal:

    1. `domains.toml`, atomically, with the load-time contract check on every script it
       references (`reload_domains/0`) — so a config whose scripts are missing,
       uncompilable or not shutdown-aware is refused here and **nothing** is applied;
    2. the scripts, which step 1 already re-reads from disk: the report carries the live
       version of each so an operator can see the edit went through;
    3. the config block of every loaded module whose block changed
       (`Kelix.ModuleSupervisor.reload_changed/0`), skipping the ones that would need a
       restart rather than dropping their live state.

  `config.toml` is deliberately **not** in the list: it is infrastructure (listeners,
  ports, media pool, the control frontals) read once at boot, and changing it means
  `systemctl restart`.

  A rejected `domains.toml` leaves steps 2 and 3 unattempted — that file says which
  script serves what and carries the registrar's own module block, so applying the rest
  under a config the node refused is exactly the half-applied state §3.2 forbids.
  """
  @spec reload_all() :: %{
          domains: :ok | {:error, term},
          version: non_neg_integer,
          scripts: %{optional(String.t()) => pos_integer},
          modules: %{optional(String.t()) => atom | tuple}
        }
  def reload_all() do
    case reload_domains() do
      :ok ->
        %{
          domains: :ok,
          version: safe(fn -> Kelix.Domains.current().version end, 0),
          scripts: safe(fn -> Kelix.ScriptRegistry.versions() end, %{}),
          modules: safe(fn -> Kelix.ModuleSupervisor.reload_changed() end, %{})
        }

      {:error, _} = err ->
        %{
          domains: err,
          version: safe(fn -> Kelix.Domains.current().version end, 0),
          scripts: %{},
          modules: %{}
        }
    end
  end

  @doc """
  Whether a `reload_all/0` report is a success — the **one** reading of it, shared by
  `kelictl`'s exit code, the REST status and the `systemctl reload` outcome.

  A skipped module is not a failure: it is a change that needs a restart, reported as
  such, and the reload itself did what it could.
  """
  @spec reload_ok?(map) :: boolean
  def reload_ok?(%{domains: :ok, modules: modules}),
    do: not Enum.any?(modules, &match?({_name, {:error, _}}, &1))

  def reload_ok?(_report), do: false

  @doc "Reload a module's config (`kelictl module reload <name>`)."
  @spec module_reload(String.t()) :: :ok | {:error, term}
  def module_reload(name) when is_binary(name), do: Kelix.ModuleSupervisor.reload(name)

  @doc "Enable/disable a media server in the pool (`kelictl mediaserver enable|disable <name>`)."
  @spec mediaserver_toggle(String.t(), boolean) :: :ok | {:error, :unknown}
  def mediaserver_toggle(name, on?) when is_boolean(on?), do: Kelix.MediaPool.toggle(name, on?)

  @doc """
  Set the runtime log level (`kelictl log-level <lvl>`).

  Goes through `Kelix.Config.set_level/1` rather than `Logger.configure/1`: the
  primary level alone leaves each sink on its own compiled-in level (console at
  `:warning`, the file backend at `:info`), so `log-level debug` answered `:ok`
  while no debug line ever reached the console or `elixip.log`.
  """
  @spec set_log_level(String.t() | atom) :: :ok | {:error, :invalid_level}
  def set_log_level(level) do
    case @log_levels[to_string(level)] do
      nil -> {:error, :invalid_level}
      lvl -> Kelix.Config.set_level(lvl)
    end
  end

  @doc """
  The level names `set_log_level/1` accepts, sorted.

  Read by `kelictl`'s shell completion: the vocabulary of a value belongs to
  whoever validates it, and a second list in the CLI would be free to disagree
  with this one.
  """
  @spec log_levels() :: [String.t()]
  def log_levels(), do: @log_levels |> Map.keys() |> Enum.sort()

  @doc """
  Every scenario script this node can be asked to reload, by name, sorted.

  The vocabulary of `kelictl reload-script <name…>`, and what its shell completion
  offers. The served configuration refers to some (`Kelix.Domains.script_refs/1` —
  the one place that enumerates them) and the registry holds others; the two sets
  overlap without either containing the other. A `domains.toml` reload only
  *validates* the scripts it names — the registry holds one from the first call that
  routes to it — so a configured script that has never been called is reloadable and
  absent from the registry, and a script whose rule was just removed is still loaded
  and still reloadable.

  Names only: which module a script compiled to, and whether the file has moved
  since, are `domain show`'s business.
  """
  @spec script_names() :: [String.t()]
  def script_names() do
    configured =
      safe(fn -> Enum.map(Kelix.Domains.script_refs(current_domains()), &elem(&1, 0)) end, [])

    (configured ++ Map.keys(loaded_scripts())) |> Enum.uniq() |> Enum.sort()
  end

  # ── drain ─────────────────────────────────────────────────────────────────────

  @doc """
  Leave the upstream rotation without touching what is in flight (`kelictl drain`).

  While draining, `Kelix.Options` answers **503** to the OPTIONS liveness pings, which
  is how an upstream proxy or load balancer learns to stop sending new traffic here.
  Registrations and calls already established keep working: nothing is torn down.

  This is the missing half of a graceful stop. `graceful_shutdown/0` used to tear the
  instances down immediately, while upstream — having no signal — kept sending new
  REGISTERs and INVITEs into a node that was dying.
  """
  @spec drain() :: :ok
  def drain() do
    Application.put_env(:kelixip, :draining, true)
    Logger.warning("Node draining: OPTIONS now answered 503, no new traffic expected.")
    :ok
  end

  @doc "Return to service (`kelictl undrain`): OPTIONS are answered 200 again."
  @spec undrain() :: :ok
  def undrain() do
    Application.put_env(:kelixip, :draining, false)
    Logger.warning("Node back in service: OPTIONS answered 200.")
    :ok
  end

  @doc "Whether the node is draining (read by `Kelix.Options` on every ping)."
  @spec draining?() :: boolean()
  def draining?(), do: Application.get_env(:kelixip, :draining, false)

  @doc """
  Drain, let upstream notice, then stop the node (`kelictl graceful-shutdown`).

  The drain comes first and is held for `[server] drain_wait_ms` (default 5 s, i.e.
  longer than a typical OPTIONS interval) so upstream takes this node out of rotation
  *before* the instances go away. Set it to 0 to stop immediately, as this function
  used to.

  The final `System.stop/0` is suppressed when `:kelixip, :graceful_stop` is `false`
  (tests), so the sequence can be exercised without killing the VM.
  """
  @spec graceful_shutdown() :: :ok
  def graceful_shutdown() do
    drain()
    wait = Application.get_env(:kelixip, :drain_wait_ms, 5_000)

    finish = fn ->
      if wait > 0, do: Process.sleep(wait)
      Kelix.InstancePool.shutdown_all(:graceful_shutdown)

      if Application.get_env(:kelixip, :graceful_stop, true) do
        Process.sleep(Application.get_env(:kelixip, :graceful_grace_ms, 2_000))
        System.stop(0)
      end
    end

    # Don't hold the caller (a kelictl RPC) for the whole drain window: it would time
    # out and leave the operator thinking the command failed.
    if wait > 0 or Application.get_env(:kelixip, :graceful_stop, true) do
      Task.start(finish)
    else
      finish.()
    end

    :ok
  end

  # ── module-contributed commands (§8.1) ────────────────────────────────────────

  @doc """
  What each loaded module contributes (`kelictl module list`, `GET /modules`).

  One entry per `[module.<name>]` block that started, carrying the two surfaces a
  module exposes and neither of which was discoverable at runtime (FW-5,
  `docs/design/DESIGN-MCU.md`): the **control commands** it declared into
  `Kelix.Control.Registry` (what an operator can run) and the **facade functions**
  it exports to scenario scripts (what a script can call, from `describe/0`).

  Generic by construction: the core names no module: a module without
  `describe_control/0` simply lists no command, one without `describe/0` no version
  and no export.
  """
  @spec module_commands() :: %{optional(String.t()) => map}
  def module_commands() do
    for {name, %{module: module}} <- safe(fn -> Kelix.ModuleRegistry.all() end, %{}), into: %{} do
      described = Kelix.ModuleRegistry.facade(name, :describe, [], %{})

      {name,
       %{
         module: module,
         version: Map.get(described, :version),
         exports: Map.get(described, :exports, []),
         commands:
           safe(fn -> Kelix.Control.Registry.commands_for(name) end, [])
           |> Enum.map(&described_command/1)
       }}
    end
  end

  # A declaration read once, here, so both frontals render the same thing: the
  # `rest:` tuple becomes an explicit method list + path template (through
  # `Kelix.Control.Route`, which owns the defaults an incomplete declaration falls
  # back to), and the optional keys get theirs. A frontal formats; it does not
  # interpret.
  defp described_command(cmd) do
    described = %{
      name: cmd.name,
      methods: Kelix.Control.Route.methods(cmd),
      path: Kelix.Control.Route.template(cmd),
      args: Enum.map(Map.get(cmd, :args, []), &described_arg/1),
      rw: Map.get(cmd, :rw, :w),
      help: Map.get(cmd, :help, ""),
      status: Map.get(cmd, :status, 200),
      errors: Map.get(cmd, :errors, %{})
    }

    # only when declared: most commands have none, and the CLI is its only reader
    case Map.get(cmd, :render) do
      nil -> described
      render -> Map.put(described, :render, render)
    end
  end

  # An argument's own help travels when it is declared — a value with a vocabulary
  # (a mosaic name, an enum, a compact syntax) explains itself where it is used,
  # rather than in prose the operator has to go and find.
  defp described_arg(arg) do
    described = %{name: arg.name, required: Map.get(arg, :required, false)}

    case Map.get(arg, :help) do
      nil -> described
      help -> Map.put(described, :help, help)
    end
  end

  @doc """
  One module's surface (`kelictl <module> help`, `GET /modules/<name>`), or
  `{:error, :unknown_module}` when no `[module.<name>]` block is loaded.
  """
  @spec module_commands(String.t()) :: {:ok, map} | {:error, :unknown_module}
  def module_commands(name) when is_binary(name) do
    case Map.fetch(module_commands(), name) do
      {:ok, entry} -> {:ok, Map.put(entry, :name, name)}
      :error -> {:error, :unknown_module}
    end
  end

  @doc """
  The status `<module> <cmd>` declares for `reason` (FW-5).

  What `kelictl` classifies a failed module command by: it holds the result but not
  the declaration, which lives here. Same function the REST frontal answers with, so
  a reason a module declared `409` is a conflict on both frontals or on neither.

  An unknown module, or a command name the module never declared, gets the default
  mapping — an ad-hoc command still fails with a usable code.
  """
  @spec command_error_status(String.t(), String.t(), term) :: 100..599
  def command_error_status(module_name, cmd, reason)
      when is_binary(module_name) and is_binary(cmd) do
    declared =
      safe(fn -> Kelix.Control.Registry.commands_for(module_name) end, [])
      |> Enum.find(%{}, &(&1.name == cmd))

    Kelix.Control.Route.error_status(declared, reason)
  end

  @doc """
  Run a module-contributed command (`kelictl <module> <cmd> <args>`). Resolves the
  module by its registered name and delegates to its `handle_control/2` (which
  never checks auth — that is the frontal's job).
  """
  @spec module_command(String.t(), String.t(), map) :: {:ok, term} | {:error, term}
  def module_command(module_name, cmd, args) when is_binary(module_name) and is_binary(cmd) do
    case Kelix.ModuleRegistry.lookup(module_name) do
      %{module: module} ->
        if function_exported?(module, :handle_control, 2),
          do: module.handle_control(cmd, bind_positional(module, cmd, args)),
          else: {:error, :no_command_surface}

      nil ->
        {:error, :unknown_module}
    end
  end

  # `kelictl presence list weshwesh.eu` — the positional form every core command
  # takes (`registration list weshwesh.eu`) — binds its bare tokens, in order, to
  # the arguments the command declares and the line did not name. Done here because
  # the declaration lives on the node: the CLI only knows it was handed a token.
  #
  # Only the CLI shape is touched (a raw token list under "args"); REST already
  # names every key. Both views are rewritten — the named key AND the raw token
  # becomes `name=value` — so a module reading either (`Kelix.Mod.Mcu.Args`
  # re-parses the tokens) sees one answer. A bare token spelling a declared name
  # stays the flag it always was, and one left over once every declared argument
  # is bound is passed through for the module to refuse.
  #
  # A bare `user@domain` is an AOR, as `registration show` reads one: for a command
  # declaring both `aor` and `domain` it binds the two (`presence show
  # bob@weshwesh.eu`). With the domain already bound, the user part alone is the
  # AOR when both name the same domain; otherwise the token is kept whole, and the
  # module answers for an AOR it does not hold rather than for another domain's bob.
  #
  # A bare `slug@domain` names a queue (or a SIP server) the same way: for a command
  # declaring both `slug` and `domain` it binds the two (`queue show
  # qtest@acd.weshwesh.eu`), with the same already-bound fallbacks as the AOR. It is
  # tried BEFORE the AOR: a command declaring both (`queue member add`) declares
  # the queue first, so `member add qtest@acd.weshwesh.eu alice@example.com` reads
  # the first token as the queue and the second as the agent.
  defp bind_positional(module, cmd, %{"args" => tokens} = args) when is_list(tokens) do
    {tokens, {args, _free}} =
      bind_tokens(tokens, declared_args(module, cmd), Map.delete(args, "args"))

    Map.put(args, "args", tokens)
  end

  defp bind_positional(_module, _cmd, args), do: args

  # The token split, shared by the run path (`bind_positional/3`) and the shell
  # completion (`positional_binding/4`): `{rewritten_tokens, {bound, free}}`.
  defp bind_tokens(tokens, declared, args) do
    free = Enum.reject(declared, &Map.has_key?(args, &1))

    Enum.flat_map_reduce(tokens, {args, free}, fn
      token, {acc, free} = unchanged when is_binary(token) and free != [] ->
        cond do
          String.contains?(token, "=") or token in declared ->
            {[token], unchanged}

          "slug" in free and String.contains?(token, "@") ->
            bind_slug(token, Map.delete(acc, token), free)

          "aor" in free and String.contains?(token, "@") ->
            bind_aor(token, Map.delete(acc, token), free)

          true ->
            [name | rest] = free
            {["#{name}=#{token}"], {acc |> Map.delete(token) |> Map.put(name, token), rest}}
        end

      token, unchanged ->
        {[token], unchanged}
    end)
  end

  @doc """
  The `{bound, free}` the bare `tokens` produce against the arguments `cmd` of
  the module registered as `module_name` declares, starting from `bound` (what
  the `name=value` words already bound) — the same split `bind_positional/3`
  applies at run time, exposed for `kelictl`'s shell completion: the token being
  completed binds the first argument still free, and a vocabulary that argument
  declares (`module_arg_values/4`) is what completion offers for it.
  """
  @spec positional_binding(String.t(), String.t(), map(), [term]) :: {map(), [String.t()]}
  def positional_binding(module_name, cmd, bound, tokens)
      when is_binary(module_name) and is_binary(cmd) and is_map(bound) and is_list(tokens) do
    case Kelix.ModuleRegistry.lookup(module_name) do
      %{module: module} ->
        {_tokens, {bound, free}} = bind_tokens(tokens, declared_args(module, cmd), bound)
        {bound, free}

      nil ->
        {bound, []}
    end
  end

  @doc """
  The value vocabularies the arguments of a module command declare, for
  `kelictl`'s shell completion.

  A `describe_control/0` argument may carry `values:` — either an atom naming a
  0-arity facade of the module returning the candidate values, or `{fun, arg_names}`
  when the vocabulary depends on what the line already holds: the facade is then
  called with the values those arguments are bound to (`nil` for one not typed
  yet), so `queue member rm <queue> <TAB>` can offer the members of the queue the
  line just named. The module owns its vocabularies — the CLI offers what this
  returns, filtered by the prefix, and nothing more.

  `arg_names` are the arguments still free (what the token being completed could
  bind) and `bound` what the words already typed bound. Returns
  `%{arg_name => [value, …]}`; an argument without `values:` is simply absent.
  """
  @spec module_arg_values(String.t(), String.t(), [String.t()], map()) ::
          %{optional(String.t()) => [String.t()]}
  def module_arg_values(module_name, cmd, arg_names, bound)
      when is_binary(module_name) and is_binary(cmd) and is_list(arg_names) and is_map(bound) do
    commands = safe(fn -> Kelix.Control.Registry.commands_for(module_name) end, [])

    case Enum.find(commands, &(&1.name == cmd)) do
      nil ->
        %{}

      cmd ->
        for arg <- Map.get(cmd, :args, []),
            is_map(arg),
            name = Map.get(arg, :name),
            name in arg_names,
            values = Map.get(arg, :values),
            values != nil,
            into: %{} do
          {name, facade_values(module_name, values, bound)}
        end
    end
  end

  defp facade_values(module_name, {fun, deps}, bound) when is_atom(fun) and is_list(deps) do
    module_name
    |> Kelix.ModuleRegistry.facade(fun, Enum.map(deps, &Map.get(bound, &1)), [])
    |> string_list()
  end

  defp facade_values(module_name, fun, _bound) when is_atom(fun) do
    module_name |> Kelix.ModuleRegistry.facade(fun, [], []) |> string_list()
  end

  defp facade_values(_module_name, _other, _bound), do: []

  defp string_list(list) when is_list(list), do: Enum.map(list, &to_string/1)
  defp string_list(_other), do: []

  defp bind_aor(token, args, free) do
    [user, domain] = String.split(token, "@", parts: 2)
    free = List.delete(free, "aor")

    cond do
      "domain" in free ->
        args = args |> Map.put("domain", domain) |> Map.put("aor", user)
        {["domain=#{domain}", "aor=#{user}"], {args, List.delete(free, "domain")}}

      same_domain?(domain, Map.get(args, "domain")) ->
        {["aor=#{user}"], {Map.put(args, "aor", user), free}}

      true ->
        {["aor=#{token}"], {Map.put(args, "aor", token), free}}
    end
  end

  # `queue show qtest@acd.weshwesh.eu`: one token is the slug and its domain,
  # exactly as `slug=qtest domain=acd.weshwesh.eu` spells them — same fallbacks
  # as `bind_aor/3` when the domain is already bound.
  defp bind_slug(token, args, free) do
    [slug, domain] = String.split(token, "@", parts: 2)
    free = List.delete(free, "slug")

    cond do
      "domain" in free ->
        args = args |> Map.put("slug", slug) |> Map.put("domain", domain)
        {["slug=#{slug}", "domain=#{domain}"], {args, List.delete(free, "domain")}}

      same_domain?(domain, Map.get(args, "domain")) ->
        {["slug=#{slug}"], {Map.put(args, "slug", slug), free}}

      true ->
        {["slug=#{token}"], {Map.put(args, "slug", token), free}}
    end
  end

  # Alias-aware when the node serves the two names, literal otherwise.
  defp same_domain?(a, b) when is_binary(a) and is_binary(b) do
    case {resolve_domain(a), resolve_domain(b)} do
      {{:ok, name}, {:ok, name}} -> true
      _ -> String.downcase(a) == String.downcase(b)
    end
  end

  defp same_domain?(_a, _b), do: false

  defp declared_args(module, cmd) do
    if function_exported?(module, :describe_control, 0) do
      safe(fn -> module.describe_control() end, [])
      |> Enum.find(%{}, &(&1.name == cmd))
      |> Map.get(:args, [])
      |> Enum.map(& &1.name)
    else
      []
    end
  end

  # ── helpers ───────────────────────────────────────────────────────────────────

  defp uptime_ms(), do: elem(:erlang.statistics(:wall_clock), 0)

  # Read from the running application's own spec, so it is the code the queried node
  # is executing — not what the package on its disk says, which after an upgrade
  # without restart is a different version.
  defp version() do
    case Application.spec(:kelixip, :vsn) do
      nil -> "unknown"
      vsn -> List.to_string(vsn)
    end
  end

  defp domain_names() do
    safe(fn -> Enum.map(Kelix.Domains.current().domains, & &1.name) end, [])
  end

  defp registrations_for(domain) do
    case Kelix.ModuleRegistry.facade("registrar", :all, [domain], %{}) do
      m when is_map(m) -> m
      _ -> %{}
    end
  end

  # Matched structurally, not as `%Kelix.Mod.Registrar.Contact{}`: the core cannot
  # reference a loadable module's struct at compile time (§16.12) — hence `Map.get`
  # for the optional fields too.
  #
  # `expires_in` is derived here rather than left to each frontal: "how long has
  # this binding left" is the operator question, and an absolute UTC timestamp is
  # not an answer to it. `source` is where the REGISTER *actually* came from, which
  # behind a NAT is not what the contact URI says — the difference is the usual
  # reason a call to a registered phone never arrives.
  defp render_contact(%{contact: uri, expires_at: at} = binding) do
    %{
      uri: uri_string(uri),
      expires_at: at,
      expires_in: expires_in(at),
      source: source_string(Map.get(binding, :received)),
      transport: transport_string(Map.get(binding, :flow_module)),
      instance: Map.get(binding, :instance),
      reg_id: Map.get(binding, :reg_id),
      methods: Map.get(binding, :methods),
      user_agent: Map.get(binding, :user_agent),
      callid: Map.get(binding, :callid),
      cseq: Map.get(binding, :cseq)
    }
  end

  defp expires_in(%DateTime{} = at), do: max(DateTime.diff(at, DateTime.utc_now()), 0)
  defp expires_in(_at), do: nil

  defp source_string({proto, ip, port}) when is_tuple(ip) do
    case :inet.ntoa(ip) do
      {:error, _} -> nil
      addr -> "#{proto} #{addr}:#{port}"
    end
  end

  defp source_string(_received), do: nil

  # The transport the binding is reachable over, named the way the stack names it
  # (`SIP.Transport.UDP.transport_str/0`) rather than by guessing from the module.
  defp transport_string(module) when is_atom(module) and not is_nil(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :transport_str, 0),
      do: module.transport_str(),
      else: nil
  end

  defp transport_string(_module), do: nil

  defp uri_string(%SIP.Uri{} = uri) do
    case SIP.Uri.serialize(uri) do
      {:ok, s} -> s
      _ -> inspect(uri)
    end
  end

  defp uri_string(other), do: inspect(other)

  # A host an operator saw on the wire is a valid argument: resolved through the
  # router's own reading (`Kelix.Domains.lookup/2` — name + aliases, case-insensitive),
  # and answered with the *canonical* name, which is what the registrar keys on.
  defp resolve_domain(name) do
    case Kelix.Domains.lookup(current_domains(), name) do
      nil -> {:error, :not_found}
      d -> {:ok, d.name}
    end
  end

  # `alice`, or the `alice@example.com` an operator copied out of a log. A domain
  # part naming *another* domain is refused rather than dropped:
  # `show example.com bob@other.example.net` must not answer for example.com's bob.
  defp aor_user(aor, domain) do
    case String.split(aor, "@", parts: 2) do
      [user] ->
        {:ok, String.downcase(user)}

      [user, dom] ->
        case resolve_domain(dom) do
          {:ok, ^domain} -> {:ok, String.downcase(user)}
          _ -> {:error, :not_found}
        end
    end
  end

  # run `fun`, returning `default` if the surface is down / raises / exits
  defp safe(fun, default) do
    fun.()
  rescue
    _ -> default
  catch
    _, _ -> default
  end
end
