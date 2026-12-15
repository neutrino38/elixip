defmodule Kelix.Router do
  @moduledoc """
  Declarative dispatch of an out-of-dialog request (design §2.1, §4).

  Three steps: **domain** (R-URI host, else To host → `name`/`aliases`) →
  **function** (method → registrar/calls/presence/chat, must be enabled) →
  **script** (the function's script, the first-match of the dial-plan for `calls`
  or of the `[[domain.chat]]` rules for `chat`, or — in the `[[domain.presence]]`
  block naming the request's event package — the first-match of its SUBSCRIBE
  rules, or its `publish` script). No global
  routing script — runtime-data routing lives inside the selected script.

  Step 3 is where the **489 Bad Event** is raised, before any script runs: a
  script serving one package must never have to check that the SUBSCRIBE or the
  PUBLISH concerns it (DESIGN-PRESENCE.md, *the Router reads `Event`*). The
  refusal carries the domain's `Allow-Events`, so the watcher learns which
  packages it could have asked for.

  `resolve/2` is the pure decision (this module's heart); quota and instance
  spawning (§4.1 steps 4-5) are layered on top by the ConfigRegistry callbacks
  (added next), which call `Kelix.Domains.current/0` then `resolve/2`.
  """

  @behaviour SIP.Session.Registrar
  @behaviour SIP.Session.Call
  @behaviour SIP.Session.Presence
  @behaviour SIP.Session.Chat
  require Logger

  alias Kelix.{Domains, Domain, DialRule, PresenceBlock, InstancePool, Conversations}

  @type function_kind :: :registrar | :calls | :presence | :chat | :options
  @type route :: %{
          domain: Domain.t(),
          function: function_kind,
          script: String.t(),
          rule: DialRule.t() | nil
        }
  @type reject ::
          {:reject, 404 | 405 | 489, String.t()} | {:reject, 405 | 489, String.t(), list}

  # method → SIP function (spec §2.1 table)
  #
  # MESSAGE is chat, a function of its own (DESIGN-CHAT.md, *chat is a function of
  # its own*): it carries no `Event`, so it could never have named one of the
  # `[[domain.presence]]` blocks. A domain with no `[[domain.chat]]` block answers
  # it 405 — what a domain serving no chat should say.
  @method_function %{
    REGISTER: :registrar,
    INVITE: :calls,
    SUBSCRIBE: :presence,
    PUBLISH: :presence,
    MESSAGE: :chat
  }

  # ── supervision-tree entry (§2.1) ────────────────────────────────────────────

  # The router is stateless — it runs no process. It still takes a place in the
  # tree so the wiring happens **in boot order**: registered as the processing
  # module here, before `Kelix.Listener.Supervisor` (the next child) accepts the
  # first request. `:ignore` = nothing to supervise.
  @spec child_spec(term) :: Supervisor.child_spec()
  def child_spec(_opts) do
    %{id: __MODULE__, start: {__MODULE__, :register_processing_modules, []}, type: :worker}
  end

  @doc """
  Register the router as the processing module for every implemented SIP function.
  Always `:ignore`.
  """
  @spec register_processing_modules() :: :ignore
  def register_processing_modules() do
    :ok = SIP.Session.ConfigRegistry.set_registration_processing_module(__MODULE__)
    # Inbound calls go through the very same resolve → quota → spawn path as
    # REGISTER; only the callback the dialog layer invokes differs. Without this
    # registration the framework answers an INVITE 500 ("no call server defined")
    # however complete the domain's dial plan is.
    :ok = SIP.Session.ConfigRegistry.set_call_processing_module(__MODULE__)
    # Out-of-dialog OPTIONS are answered by Kelix.Options (200 with our Allow, or
    # 503 while draining) unless a [[domain.options]] rule hands them to a script,
    # which then comes back here through `dispatch/3`. Without a module registered
    # the framework answers 500, which upstream reads as "node broken" — so this
    # registration is what makes kelixip pingable at all.
    :ok = SIP.Session.ConfigRegistry.set_options_processing_module(Kelix.Options)
    # SUBSCRIBE and PUBLISH take the same resolve → quota → spawn path; what
    # differs is the step-3 reading of `Event`. Without this registration the
    # framework answers 500 to a SUBSCRIBE, whatever the domain declares.
    :ok = SIP.Session.ConfigRegistry.set_presence_processing_module(__MODULE__)
    # An out-of-dialog MESSAGE has a slot of its own; the same resolve → quota →
    # spawn path, with the `[[domain.chat]]` rules for step 3.
    :ok = SIP.Session.ConfigRegistry.set_chat_processing_module(__MODULE__)
    :ignore
  end

  # ── processing-module callbacks (registered in SIP.Session.ConfigRegistry) ───

  @impl SIP.Session.Registrar
  def on_new_registration(dialog_id, registerreq, _transaction_id),
    do: dispatch(dialog_id, registerreq)

  @impl SIP.Session.Registrar
  def on_registration_expired(_dialog_id, _app_pid), do: :ok

  @impl SIP.Session.Call
  def on_new_call(dialog_id, invitereq, _transaction_id),
    do: dispatch(dialog_id, invitereq)

  # The instance is monitored by `Kelix.InstancePool`, which frees its slot on
  # `:DOWN`; there is nothing left for the dialog layer to tell us here.
  @impl SIP.Session.Call
  def on_call_end(_dialog_id, _app_pid), do: :ok

  @impl SIP.Session.Presence
  def on_new_subscribe(dialog_id, subreq, _transaction_id), do: dispatch(dialog_id, subreq)

  @impl SIP.Session.Presence
  def on_new_publish(dialog_id, pubreq, _transaction_id), do: dispatch(dialog_id, pubreq)

  # Same as `on_call_end/2`: the instance's slot is freed by the pool's monitor,
  # and the scenario has already been handed its own `{:subscription_terminated, …}`.
  @impl SIP.Session.Presence
  def on_subscription_expired(_dialog_id, _app_pid), do: :ok

  # An out-of-dialog MESSAGE goes through the same resolution as every other
  # request: its domain's `[[domain.chat]]` rules pick the script, and a domain
  # with none answers 405 with the `Allow` this node advertises.
  #
  # Not having this callback at all was a crash, not a refusal:
  # `SIP.Session.ConfigRegistry` called a function that did not exist,
  # `SIP.DialogImpl.init/1` died on the `:undef`, and the sender got nothing to
  # read. Linphone's typing indicator is an out-of-dialog MESSAGE, so it happened on
  # the first chat window anyone opened.
  @impl SIP.Session.Chat
  def on_message(dialog_id, msgreq, _transaction_id), do: dispatch(dialog_id, msgreq)

  # ── OPTIONS: the core answers, unless a [[domain.options]] rule claims it ─────

  @doc """
  Who serves an out-of-dialog OPTIONS, decided before any dialog exists:

    * `{:route, route}` — a `[[domain.options]]` rule names a script;
    * `:core` — `Kelix.Options` answers it: the host matches no domain, the domain
      declares no rule, or the R-URI has no user-part and no `keepalive` rule;
    * `{:reject, 404, reason}` — a user-part no rule matches, as for a call.

  An unknown host is `:core`, not 404: a load balancer pinging an address is
  asking whether the node is up, not whether it serves that name. And the
  `default` rule never serves an R-URI without a user-part: `options-probe-ua.exs`
  would answer the load balancer's ping 480.

  The drain is not decided here: `Kelix.Options` answers 503 before asking.
  """
  @spec resolve_options(Domains.t(), map) :: {:route, route} | :core | reject
  def resolve_options(%Domains{} = domains, req) when is_map(req) do
    host = req_host(req)

    with %Domain{} = domain <- host && Domains.lookup(domains, host),
         {:ok, script} <- pick_options_script(domain, ruri_user(req), req) do
      {:route, %{domain: domain, function: :options, script: script, event_package: nil}}
    else
      {:reject, _, _} = reject -> reject
      _ -> :core
    end
  end

  defp pick_options_script(%Domain{options_keepalive: nil}, user, _req)
       when user in [nil, ""],
       do: :core

  defp pick_options_script(%Domain{options_keepalive: script}, user, _req)
       when user in [nil, ""],
       do: {:ok, script}

  defp pick_options_script(%Domain{options: []}, _user, _req), do: :core

  defp pick_options_script(%Domain{options: rules, name: name}, user, req) do
    case Enum.find(rules, &DialRule.matches?(&1, user)) do
      %DialRule{script: s} ->
        {:ok, s}

      nil ->
        log_reject(
          req,
          "destination #{req_uri_str(req)} does not match any options rule declared " <>
            "in domain #{name} (#{length(rules)} [[domain.options]] rule(s) tried)"
        )

        {:reject, 404, "Not Found"}
    end
  end

  @doc """
  Full dispatch of an out-of-dialog request: resolve (this module) then reserve a
  slot + spawn via `Kelix.InstancePool`. Returns `{:accept, pid}` or
  `{:reject, code, reason}` (404 from routing, 503 quota, 500 script load) — or
  `{:reject, code, reason, fields}` when the refusal carries a header of its own,
  which the dialog layer puts on the response: `Allow` on a 405 (RFC 3261
  §21.4.6), the domain's `Allow-Events` on a 489.
  """
  @spec dispatch(pid | nil, map, Domains.t() | nil) ::
          {:accept, pid} | {:reject, integer, String.t()} | {:reject, integer, String.t(), list}
  def dispatch(dialog_id, req, domains \\ nil) do
    started = System.monotonic_time()
    domains = domains || Domains.current()

    resolved =
      if Map.get(req, :method) == :OPTIONS,
        do: resolve_options(domains, req),
        else: resolve(domains, req)

    case resolved do
      # The configuration was reloaded between `Kelix.Options.on_options/2` routing
      # this OPTIONS to a script and its dialog reaching us: the answer is the one
      # the core would have given, carried by the refusal of the dialog.
      :core ->
        {:reply, code, reason, fields} = Kelix.Options.core_answer()
        reject_metric(req, code, started)
        {:reject, code, reason, fields}

      {:reject, code, reason} ->
        reject_metric(req, code, started)
        {:reject, code, reason}

      {:reject, code, reason, fields} ->
        reject_metric(req, code, started)
        {:reject, code, reason, fields}

      {:route, %{domain: domain, function: function, script: script} = resolved} ->
        # The routing decision itself, before the quota and the spawn: without it
        # the only script name in the log is the one the operator *believes* is
        # served, and a dial-plan mismatch is invisible until someone reads the
        # media the call actually produced.
        Logger.info(
          module: __MODULE__,
          message:
            "dial-plan: #{Map.get(req, :method)} #{ruri_user(req) || "-"}@#{domain.name} " <>
              "-> #{function} script #{script}"
        )

        conversation = conversation_for(domain, resolved, req)

        route = %{
          domain: domain.name,
          function: function,
          script: script,
          max_calls: domain.max_calls,
          conversation: conversation,
          version: domains.version
        }

        emit_accept(
          InstancePool.accept(route, dialog_id, req, overrides_for(domain, req, conversation)),
          domain.name,
          function,
          started
        )
    end
  end

  # routing reject (404 no-domain / 405 method / 489 event package): label by host
  # + method, since no domain or no block was resolved to label it by.
  defp reject_metric(req, code, started) do
    domain = req_host(req) || "unknown"
    function = method_function(req)
    Kelix.Metrics.Emit.dispatch_rejected(domain, function, code)

    Kelix.Metrics.Emit.dispatch_duration(
      domain,
      function,
      :rejected,
      System.monotonic_time() - started
    )
  end

  # single dispatch-metric funnel: label the InstancePool outcome (accepted, or
  # 503 quota / 500 load reject) by the resolved domain + function
  defp emit_accept({:accept, _pid} = ok, domain, function, started) do
    Kelix.Metrics.Emit.dispatch_accepted(domain, function)

    Kelix.Metrics.Emit.dispatch_duration(
      domain,
      function,
      :accepted,
      System.monotonic_time() - started
    )

    ok
  end

  defp emit_accept({:reject, code, _reason} = rej, domain, function, started) do
    Kelix.Metrics.Emit.dispatch_rejected(domain, function, code)

    Kelix.Metrics.Emit.dispatch_duration(
      domain,
      function,
      :rejected,
      System.monotonic_time() - started
    )

    rej
  end

  # method → function label for a routing reject (SUBSCRIBE/PUBLISH/… → :presence)
  defp method_function(%{method: :OPTIONS}), do: :options
  defp method_function(req), do: Map.get(@method_function, Map.get(req, :method), :unknown)

  # Config overrides injected into every spawned instance: the domain name (so the
  # script no longer hardcodes it — migration §14) and, when a media pool is up, the
  # per-call MCU it selected (§9). The `:mediaserver_instance` key lands in the
  # instance's context appdata and is preferred by `media_connect/0` over the global
  # media env, so concurrent calls don't race on a shared adapter config.
  #
  # A presence instance also gets the **event package** its block declares, for the
  # same reason it gets the domain: the script is the domain's, the package is the
  # block's, and a script hardcoding either serves one deployment.
  #
  # A chat instance gets its **conversation key**: it is what marks it as serving a
  # conversation (`SIP.Session.Page` then reports the pages it sends as activity),
  # and what it hibernates under (C3d).
  defp overrides_for(%Domain{name: name} = domain, req, conversation) do
    base =
      case media_override() do
        nil -> [domain: name]
        cfg -> [domain: name, mediaserver_instance: cfg]
      end

    base =
      case conversation do
        %{key: key} -> [{:conversation, key} | base]
        nil -> base
      end

    case presence_block(domain, req) do
      %PresenceBlock{event_package: package} -> [{:event_package, package} | base]
      _ -> base
    end
  end

  # One scenario per conversation, not per MESSAGE (chat-basic-plan, C3b, C3c):
  # `Kelix.Conversations` computes which one this request belongs to — From, To and
  # the flow it came in on — and `Kelix.InstancePool` finds or starts its instance.
  # Routing a MESSAGE into a live conversation is the router's decision, and it is
  # what lets the script challenge the first one only. The connection, when the
  # flow has one, goes along so the pool can tell the instance when it drops.
  # An in-dialog MESSAGE never gets here — it reaches its dialog's instance.
  defp conversation_for(%Domain{name: name}, %{function: :chat, rule: %DialRule{} = rule}, req) do
    case Conversations.key(name, rule, req) do
      nil ->
        nil

      key ->
        %{
          key: key,
          idle_timeout: rule.idle_timeout,
          connection: SIP.Msg.Ops.source_connection(req)
        }
    end
  end

  defp conversation_for(_domain, _resolved, _req), do: nil

  # Ask the pool for an MCU. Three outcomes, and the middle one used to be lost in
  # the other two:
  #
  #   * an MCU              → its module and url, for this call only
  #   * NO POOL AT ALL      → `nil`: fall back to the global `:mediaserver` config.
  #     That is a pool-less deployment, and the standalone `elixipp` tool, both of
  #     which legitimately name their media server in configuration.
  #   * a pool that has NOTHING serviceable → `[module: :unavailable]`, which
  #     `media_connect/0` refuses to connect to.
  #
  # The last case returned `nil` too, so the instance fell back to the global
  # config — which defaults to `module: :mockup`. A production server that lost its
  # media server therefore routed real traffic to a TEST STUB: the call signalled
  # perfectly, `Scenario … succeeded` was logged, and neither party saw or heard
  # anything. Observed 2026-08-13, with the media server alive but wedged (its
  # accept queue full, so probes timed out rather than being refused).
  #
  # A pool that answered "nothing" is information, not an absence of it. Falling
  # back to configuration at that point overrides a live measurement with a static
  # guess, and the guess is a stub.
  #
  # Public for one reason: this three-way distinction IS the fix, and the defect it
  # replaces lived for months in wiring that no test could reach. Not part of the
  # supported API.
  @doc """
  A media server carrying every addressing profile this call needs, as
  `media_connect/0` asks for it once `b2bua_resolve/1` has resolved the targets
  (docs/design/DESIGN-FRAMEWORK.md, "Network profiles").

  Declared to the framework as `:elixip2, :mediaserver_selector` — the framework
  cannot reach `Kelix.MediaPool`, which is a kelixip surface, so the selection is
  injected rather than called.

  Same three outcomes as `media_override/1`, and the middle one matters more
  here: a pool with no server carrying the needed interface answers
  `module: :unavailable`, and the call is refused instead of placing its media
  where the peer cannot reach it.
  """
  @spec media_for_profiles([{:ipv4 | :ipv6, :internal | :public}]) :: keyword()
  def media_for_profiles(profiles), do: media_override(Kelix.MediaPool, profiles)

  @doc false
  @spec media_override(GenServer.server(), [{:ipv4 | :ipv6, :internal | :public}]) ::
          keyword() | nil
  def media_override(pool \\ Kelix.MediaPool, profiles \\ []) do
    case Process.whereis(pool) do
      nil ->
        nil

      _pid ->
        case Kelix.MediaPool.checkout(pool, profiles) do
          {:ok, %{name: name, module: module, url: url}} ->
            # `name:` is inert for `media_connect/0` — it reads `:module` and `:url` —
            # and it is what the monitor's `mediaserver` column shows: an operator
            # reading `kelictl monitor` next to `kelictl mediaserver list` needs the
            # same word in both, not a url on one side and a name on the other.
            [name: name, module: module, url: url]

          {:error, reason} ->
            # Loud on purpose: this is the whole media plane being unavailable, and
            # the silence around it is what made the failure above take an evening
            # to find. The pool's own health verdict is not otherwise logged, and
            # `mediaserver.down` belongs to the MCU module, which a B2BUA call does
            # not go through.
            Logger.error(
              module: __MODULE__,
              message:
                "no serviceable media server in the pool (#{inspect(reason)}): " <>
                  "calls needing media will be refused. " <>
                  "Pool status: #{inspect(safe_pool_status(pool))}"
            )

            [module: :unavailable]
        end
    end
  end

  # Status for the log line above, defensively: a pool that is mid-restart must not
  # turn a refusal into a crash.
  defp safe_pool_status(pool) do
    Kelix.MediaPool.status(pool)
  rescue
    _ -> :unavailable
  catch
    _, _ -> :unavailable
  end

  @doc """
  Resolve a request against a domains snapshot.

  Returns `{:route, %{domain, function, script, rule}}` — `rule` the dial-plan,
  chat or SUBSCRIBE rule that matched, `nil` for the other functions — or a `{:reject, code, reason}`:
  `404` (no domain / no dial-plan match), `405` (method's function not enabled, or
  no script declared for it on the package asked for). An event package the domain
  does not serve is `{:reject, 489, reason, [{"Allow-Events", …}]}` — the one
  refusal that carries a header of its own.
  """
  @spec resolve(Domains.t(), map) :: {:route, route} | reject
  def resolve(%Domains{} = domains, req) when is_map(req) do
    with {:ok, domain} <- match_domain(domains, req),
         {:ok, function} <- function_for(req, domain),
         {:ok, script, rule} <- pick_script(domain, function, req) do
      {:route, %{domain: domain, function: function, script: script, rule: rule}}
    end
  end

  # ── 1. domain (R-URI host, else To host) ─────────────────────────────────────

  defp match_domain(domains, req) do
    host = req_host(req)

    case host && Domains.lookup(domains, host) do
      %Domain{} = d ->
        {:ok, d}

      _ ->
        log_reject(
          req,
          if(host,
            do: "domain #{host} not declared in domains.toml",
            else: "no domain in the Request-URI nor in the To header"
          )
        )

        report_invalid_domain(req, if(host, do: :unknown_domain, else: :no_domain))
        {:reject, 404, "Not Found"}
    end
  end

  # A request for a domain this node does not serve is what a scanner sends first
  # (docs/design/fail2ban-plan.md). An OPTIONS is not one: a load balancer pinging
  # an address asks whether the node is up, and `resolve_options/2` answers it
  # from the core without coming here.
  defp report_invalid_domain(%{method: :OPTIONS}, _reason), do: :ok

  defp report_invalid_domain(req, reason) do
    {proto, ip, port} = SIP.Msg.Ops.source_flow(req) || {nil, nil, nil}

    Elixip.Security.report(%Elixip.Security.Incident{
      type: :invalid_domain,
      src: ip,
      port: port,
      proto: proto,
      method: Map.get(req, :method),
      reason: reason
    })
  end

  defp req_host(req) do
    ruri_host(Map.get(req, :ruri)) || ruri_host(Map.get(req, :to))
  end

  defp ruri_host(%SIP.Uri{domain: d}) when is_binary(d), do: d
  defp ruri_host(_), do: nil

  # ── 2. function (method → function, must be enabled on the domain) ────────────

  defp function_for(req, domain) do
    case Map.get(@method_function, Map.get(req, :method)) do
      nil ->
        log_reject(req, "method #{Map.get(req, :method)} is not routable out of dialog")
        method_not_allowed()

      function ->
        if function_enabled?(domain, function) do
          {:ok, function}
        else
          log_reject(req, not_configured(function, domain))
          method_not_allowed()
        end
    end
  end

  # RFC 3261 §21.4.6 makes `Allow` mandatory on a 405: a refusal that does not say
  # what IS allowed leaves the sender to find out by trying. The list is
  # `Kelix.Options`', the one this node already advertises on OPTIONS, so a UA
  # reading the two reads one answer.
  defp method_not_allowed(),
    do: {:reject, 405, "Method Not Allowed", [{"Allow", Kelix.Options.allow()}]}

  defp not_configured(:registrar, %Domain{name: name}),
    do:
      "registrar not configured in domains.toml for domain #{name} (no [domain.registrar] block)"

  defp not_configured(:presence, %Domain{name: name}),
    do:
      "presence not configured in domains.toml for domain #{name} " <>
        "(no [[domain.presence]] block)"

  defp not_configured(:calls, %Domain{name: name}),
    do: "no call rule declared in domains.toml for domain #{name} (no [[domain.call]] block)"

  defp not_configured(:chat, %Domain{name: name}),
    do: "chat not configured in domains.toml for domain #{name} (no [[domain.chat]] block)"

  @doc "Is `function` enabled on `domain`? (a function block present = enabled)"
  @spec function_enabled?(Domain.t(), function_kind) :: boolean
  def function_enabled?(%Domain{registrar: r}, :registrar), do: not is_nil(r)
  def function_enabled?(%Domain{presence: p}, :presence), do: p != []
  def function_enabled?(%Domain{dial_plan: dp}, :calls), do: dp != []
  def function_enabled?(%Domain{chat: rules}, :chat), do: rules != []

  # ── 3. script (function script, dial-plan or chat first-match, presence block) ─

  defp pick_script(%Domain{registrar: %{script: s}}, :registrar, _req), do: {:ok, s, nil}

  # The event package decides, not the method: one domain serves as many packages
  # as it declares blocks, and which of them this request is about is written in
  # its `Event` header. Read through `SIP.Msg.Ops` like every other header
  # (CLAUDE.md, *Message Layer*) — a second reading here is how two answers to one
  # question start, and the instance's own `accept_subscription/1` is the first.
  #
  # Within the block, a SUBSCRIBE goes through the block's rules exactly as an
  # INVITE goes through the dial-plan: first match on the R-URI user part, 404
  # when none. A PUBLISH has one script, or none (405).
  defp pick_script(%Domain{} = domain, :presence, req) do
    case {presence_block(domain, req), Map.get(req, :method)} do
      {%PresenceBlock{subscribe: rules}, :SUBSCRIBE} ->
        first_match(rules, domain, "presence.subscribe", req)

      {%PresenceBlock{publish: script}, :PUBLISH} when is_binary(script) ->
        {:ok, script, nil}

      {%PresenceBlock{} = block, method} ->
        # The package is served, this method on it is not: a `dialog` block
        # with no `publish` script is subscribed to and published by nobody.
        log_reject(
          req,
          "event package #{inspect(block.event_package)} is served on domain " <>
            "#{domain.name}, but no #{method} script is declared for it"
        )

        method_not_allowed()

      {nil, _method} ->
        refuse_event_package(domain, req)
    end
  end

  defp pick_script(%Domain{dial_plan: rules} = domain, :calls, req),
    do: first_match(rules, domain, "call", req)

  # The dial plan's reading, on the chat rules: `mybot@domain` reaches the bot's
  # script, anything else the catch-all's.
  defp pick_script(%Domain{chat: rules} = domain, :chat, req),
    do: first_match(rules, domain, "chat", req)

  defp first_match(rules, %Domain{name: name}, key, req) do
    user = ruri_user(req)

    case Enum.find(rules, &DialRule.matches?(&1, user || "")) do
      %DialRule{script: s} = rule ->
        {:ok, s, rule}

      nil ->
        log_reject(
          req,
          "destination #{req_uri_str(req)} does not match any #{key} rule declared " <>
            "in domain #{name} (#{length(rules)} [[domain.#{key}]] rule(s) tried)"
        )

        {:reject, 404, "Not Found"}
    end
  end

  defp ruri_user(req) do
    case Map.get(req, :ruri) do
      %SIP.Uri{userpart: u} -> u
      _ -> nil
    end
  end

  # ── the event package a presence request names ───────────────────────────────

  @doc """
  The `[[domain.presence]]` block serving `req`'s event package, or nil.

  Public because the module facing the collection asks the same question of a
  request it is handed, and asking it twice is how two answers to one question
  start. A request with no `Event` header matches no block: the package is what
  says which state is being asked for, so its absence is the same answer as a
  package this domain does not serve (RFC 6665 §8.2.1).
  """
  @spec presence_block(Domain.t(), map) :: PresenceBlock.t() | nil
  def presence_block(%Domain{presence: blocks}, req) do
    case SIP.Msg.Ops.event_package(req) do
      {name, _id} -> Enum.find(blocks, &(&1.event_package == name))
      nil -> nil
    end
  end

  @doc """
  The packages a domain serves, as the `Allow-Events` header value — the answer to
  "which ones could I have asked for".

  A property of the domain, never of the node (plan decision 3): two domains on
  one node may serve different packages, so it is composed here and put on the
  responses that already know their domain — the 489 below, and the 2xx the
  notifier scenario sends.
  """
  @spec allow_events(Domain.t()) :: String.t()
  def allow_events(%Domain{} = domain),
    do: SIP.Msg.Ops.allow_events(Domains.event_packages(domain))

  # 489 Bad Event, raised before any script runs, carrying what this domain does
  # serve. Without `Allow-Events` the watcher is told "not that one" and has no way
  # to find out which — RFC 6665 §4.4.7 makes the header the actionable half of the
  # refusal, as `Min-Expires` is for a 423.
  defp refuse_event_package(%Domain{} = domain, req) do
    asked =
      case SIP.Msg.Ops.event_package(req) do
        {name, _id} -> inspect(name)
        nil -> "(no Event header)"
      end

    log_reject(
      req,
      "event package #{asked} is not served on domain #{domain.name} " <>
        "(declared: #{allow_events(domain)})"
    )

    {:reject, 489, "Bad Event", [{"Allow-Events", allow_events(domain)}]}
  end

  # ── why a request was refused, in the operator's words ───────────────────────

  # Every routing reject used to leave nothing but a metric, so "kelixip answers
  # 404 to my INVITE" could not be told from "kelixip answers 404 to my REGISTER
  # for want of a [domain.registrar] block" without reading domains.toml next to a
  # capture. The line names the request AND the domains.toml block that is missing.
  defp log_reject(req, cause) do
    Logger.info(
      module: __MODULE__,
      message: "#{Map.get(req, :method)} #{req_uri_str(req)} rejected: #{cause}"
    )
  end

  # The R-URI as it arrived, else the To URI (the host fallback of `req_host/1`).
  # `serialize_ruri/1` needs a host: a request with neither is already rejected by
  # step 1, and must not crash the line that says so.
  defp req_uri_str(req) do
    case Map.get(req, :ruri) || Map.get(req, :to) do
      %SIP.Uri{domain: d} = uri when is_binary(d) or is_tuple(d) ->
        {:ok, str} = SIP.Uri.serialize_ruri(uri)
        str

      _ ->
        "(no URI)"
    end
  end

  @doc "The functions enabled on a domain, for an `Allow` header (405 responses)."
  @spec enabled_methods(Domain.t()) :: [atom]
  def enabled_methods(%Domain{} = d) do
    for {method, function} <- @method_function, function_enabled?(d, function), do: method
  end
end
