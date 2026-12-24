defmodule Kelix.Mod.Queue do
  @moduledoc """
  Call queues (ACD) — design `docs/design/DESIGN-ACD.md`.

  A queue is a named object of one (ACD) domain: members (agents) and a
  distribution policy, persisted in this module's state file and fed by kelictl
  and the REST API. Lot A2 of `acd-plan.md` built the object, its members, the
  store and the control surface, one `Kelix.Mod.Queue.Server` process per
  queue; lot A4 made this module the queues' `SIP.B2bua.TargetProvider` —
  `peer/2` hands the script a peer whose hunt the queue drives, `next_target/3`
  and `attempt_ended/3` are the callbacks the framework calls on it. Lot A5
  added the agent login: ONE `agent_login` / `agent_logout` function, called by
  both login scenarios — `register-agent.exs` on the REGISTER vector,
  `subscribe-agent.exs` on the SUBSCRIBE vector (with `queue:`) — the mode each
  member declares with its `autologin` flag deciding which vector applies —
  and the queues' own presence, reported with `Kelix.Mod.Presence.report/4` from
  their agents' availability — `open` while one member can take a call, `open`
  + RPID `busy` while none can but one is still logged in, `closed` when none
  is — so the agent's NOTIFY on its login SUBSCRIBE carries a document.

  ## Configuration

      [module.queue]
      queue_file = "/var/lib/kelixip/queues.json"
      poll_ms    = 1000

  `validate_config/1` refuses the block without the `registrar`, `presence` and
  `dialog_state` modules loaded. Without `queue_file` the queues live in memory
  and a restart forgets them, which the module says at start.

  ## Control

      kelictl queue create domain=acd.example.com slug=support ring_timeout=20
      kelictl queue list [domain]
      kelictl queue show acd.example.com support
      kelictl queue update acd.example.com support wrapup=10
      kelictl queue delete acd.example.com support
      kelictl queue member add acd.example.com support alice@example.com
      kelictl queue member rm acd.example.com support alice@example.com

  Each command also takes the queue as one bare `slug@domain` token (`queue show
  support@acd.example.com`), and the shell completion offers exactly that: the
  queues as `slug@domain` on every command, the members of the named queue on the
  member commands (`values:` on the `slug` / `aor` arguments, answered by the
  `queue_refs/0` and `member_aors/2` facades).

  A queue follows its domain: deleting the ACD domain deletes its queues, and
  deleting a users' domain removes its users from every queue — `purge_domain/1`,
  called by the core on `kelictl domain delete`.
  """
  use GenServer
  @behaviour Kelix.Module
  @behaviour SIP.B2bua.TargetProvider
  require Logger

  alias Kelix.Mod.Presence
  alias Kelix.Mod.Queue.{Agents, Definition, Member, Server, Store}
  alias Kelix.Mod.SipServers

  @doc """
  Take the module's blocks into a scenario: `use Kelix.Mod.Queue` aliases the
  module (so `Queue.SBB.queue()` reads as which module provides the verb) and
  requires the SBB face, and teaches the scenario that `:queue` is a block
  namespace, so `on_events` classifies the block's returns as scenario events.
  """
  defmacro __using__(_opts) do
    SIP.Scenario.register_namespace(__CALLER__.module, :queue)

    quote do
      alias Kelix.Mod.Queue
      require Kelix.Mod.Queue.SBB
    end
  end

  @servers Kelix.Mod.Queue.Servers
  @children Kelix.Mod.Queue.Children

  @config_keys ~w(module queue_file poll_ms)
  @default_poll_ms 1000
  # How often the service looks for a queue whose server is gone — a server is
  # `restart: :temporary` and the supervisor does not bring it back.
  @sweep_ms 5_000
  @required_modules ~w(registrar presence dialog_state)
  @presence_retry_ms 1_000

  # ── Kelix.Module behaviour ───────────────────────────────────────────────────

  @impl Kelix.Module
  def child_spec(_name, config) do
    %{id: __MODULE__, type: :supervisor, start: {__MODULE__, :start_tree, [config]}}
  end

  @doc false
  # The registry and the server processes first, the agents table and the service
  # after them, `:rest_for_one`: the service starts the servers and feeds the
  # agents table, and one that outlived them would answer for a queue they no
  # longer know.
  def start_tree(config) do
    Supervisor.start_link(
      [
        {Registry, keys: :unique, name: @servers},
        {DynamicSupervisor, name: @children, strategy: :one_for_one},
        {Agents, []},
        %{id: :service, start: {__MODULE__, :start_link, [config]}}
      ],
      strategy: :rest_for_one
    )
  end

  @impl Kelix.Module
  # Declared so Kelix.ModuleSupervisor starts registrar, presence and dialog_state
  # BEFORE this module: "queue" sorts before "registrar" alphabetically, and
  # validating before registrar is registered would skip the module at boot.
  def required_modules, do: @required_modules

  @impl Kelix.Module
  def validate_config(config) when is_map(config) do
    case Map.keys(config) -- @config_keys do
      [] ->
        with :ok <- queue_file(Map.get(config, "queue_file")),
             :ok <- poll_ms(Map.get(config, "poll_ms")),
             :ok <- check_required_modules() do
          :ok
        end

      unknown ->
        {:error, "[module.queue]: unknown key(s) #{Enum.join(unknown, ", ")}"}
    end
  end

  def validate_config(_), do: {:error, "block must be a table"}

  defp queue_file(nil), do: :ok
  defp queue_file(path) when is_binary(path) and path != "", do: :ok
  defp queue_file(other), do: {:error, "queue_file must be a path, got #{inspect(other)}"}

  defp poll_ms(nil), do: :ok
  defp poll_ms(n) when is_integer(n) and n > 0, do: :ok
  defp poll_ms(other), do: {:error, "poll_ms must be a positive integer, got #{inspect(other)}"}

  # The queue reads the registrar, the composite presence and the dialog feed:
  # without them it cannot decide who may take a call. Without the registry (a
  # bare unit test) there is nothing to check.
  defp check_required_modules do
    if Process.whereis(Kelix.ModuleRegistry) do
      Enum.find_value(required_modules(), :ok, fn name ->
        if Kelix.ModuleRegistry.lookup(name), do: nil, else: {:error, {:missing_module, name}}
      end)
    else
      :ok
    end
  end

  @impl Kelix.Module
  # The script interface: `peer/2` (lot A4), the agent login (lot A5) — ONE
  # `agent_login` / `agent_logout` function, called by both login scenarios:
  # `register-agent.exs` (the REGISTER vector) and `subscribe-agent.exs` (the
  # SUBSCRIBE vector, with `queue:`) — and the live view (lot A7):
  # `subscribe_queues/2` / `unsubscribe_queues/2`, reached through
  # `Kelix.Control.subscribe_queues/2`. The two completion facades (`queue_refs/0`,
  # `member_aors/2`) answer `kelictl`'s shell completion through
  # `Kelix.Control.module_arg_values/4`.
  def describe() do
    %{
      version: "1.0",
      exports: [
        peer: 2,
        peer: 3,
        agent_login: 2,
        agent_login: 3,
        agent_logout: 2,
        agent_logout: 3,
        subscribe_queues: 2,
        unsubscribe_queues: 2,
        subscribe_call_events: 1,
        subscribe_agent_events: 1,
        queue_refs: 0,
        member_aors: 2
      ]
    }
  end

  @queue_path "/queues/:domain/:slug"

  # The `slug` argument of every queue command completes to the queues as
  # `slug@domain` tokens — the bare form that binds both (one token, `queue show
  # support@acd.example.com`). The `aor` of a member command completes to the
  # members of the queue the line already named.
  @slug_arg %{name: "slug", required: true, values: :queue_refs}
  @member_aor_arg %{
    name: "aor",
    required: true,
    help: "user@domain",
    values: {:member_aors, ["slug", "domain"]}
  }

  @impl Kelix.Module
  def describe_control() do
    key_args = [%{name: "domain", required: true}, @slug_arg]

    queue_args =
      for f <- Definition.fields(), f not in ["domain", "slug"], do: %{name: f, required: false}

    [
      %{
        name: "create",
        rest: {:post, "/queues"},
        status: 201,
        location: @queue_path,
        errors: %{exists: 409, unknown_domain: 400},
        rw: :w,
        args: key_args ++ queue_args,
        help: "Declare a call queue of an ACD domain"
      },
      %{
        name: "list",
        rest: {:get, "/queues"},
        rw: :r,
        args: [%{name: "domain", required: false}],
        render: %{kind: :table, columns: ~w(domain slug strategy members)},
        help: "List the queues, optionally of one domain"
      },
      %{
        name: "show",
        rest: {:get, @queue_path},
        errors: %{not_found: 404},
        rw: :r,
        args: key_args,
        render: %{
          kind: :detail,
          fields:
            ~w(domain slug strategy ring_timeout wrapup max_wait join_empty retry autopause announce),
          nested: %{"members" => %{columns: ~w(aor autopaused autologin ext_proxy1 ext_proxy2 webrtc)}}
        },
        help: "Show one queue: its definition and its members"
      },
      %{
        name: "update",
        rest: {[:put, :patch], @queue_path},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args ++ queue_args,
        help: "Change a queue; the fields not given are kept"
      },
      %{
        name: "delete",
        rest: {:delete, @queue_path},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args,
        help: "Delete a queue"
      },
      %{
        name: "member add",
        rest: {:post, @queue_path <> "/members"},
        errors: %{not_found: 404, exists: 409, unknown_domain: 400},
        rw: :w,
        args:
          key_args ++
            [
              Map.put(@member_aor_arg, :help, "user@domain"),
              %{
                name: "autologin",
                required: false,
                help: "true: a REGISTER logs the agent in; false (default): login by SUBSCRIBE"
              },
              %{
                name: "webrtc",
                required: false,
                help:
                  "false: the agent's device never does WebRTC — offered plain SIP/RTP " <>
                    "straight away when the queue relays media (default: true)"
              },
              %{
                name: "ext_proxy1",
                required: false,
                help:
                  "slug of a sip-proxy server of the queue's domain: an external agent " <>
                    "reached through that proxy (acd-proxy-exterieur.md)"
              },
              %{
                name: "ext_proxy2",
                required: false,
                help: "fallback proxy slug of an external agent, tried when ext_proxy1 fails"
              }
            ],
        help: "Add a member (agent) to a queue"
      },
      %{
        name: "member update",
        rest: {[:put, :patch], @queue_path <> "/members/:aor"},
        errors: %{not_found: 404},
        rw: :w,
        args:
          key_args ++
            [
              @member_aor_arg,
              %{
                name: "autologin",
                required: false,
                help: "true: a REGISTER logs the agent in; false: login by SUBSCRIBE (absent: kept)"
              },
              %{
                name: "webrtc",
                required: false,
                help:
                  "false: the agent's device never does WebRTC — offered plain SIP/RTP " <>
                    "straight away when the queue relays media (absent: kept)"
              },
              %{
                name: "ext_proxy1",
                required: false,
                help:
                  "slug of a sip-proxy server of the queue's domain: an external agent " <>
                    "reached through that proxy (absent: kept, empty: cleared)"
              },
              %{
                name: "ext_proxy2",
                required: false,
                help: "fallback proxy slug (absent: kept, empty: cleared)"
              }
            ],
        help:
          "Change a member's own fields (autologin, webrtc, ext_proxy1, ext_proxy2); the fields not given are kept"
      },
      %{
        name: "member rm",
        rest: {:delete, @queue_path <> "/members/:aor"},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args ++ [@member_aor_arg],
        help: "Remove a member from a queue"
      },
      %{
        name: "member unpause",
        rest: {:post, @queue_path <> "/members/:aor/unpause"},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args ++ [@member_aor_arg],
        help: "Lift the queue's autopause flag of a member (lot A9)"
      }
    ]
  end

  @impl Kelix.Module
  def handle_control(command, args) when is_map(args) do
    Kelix.Module.safe_call(__MODULE__, {:control, command, Map.delete(args, "args")})
  end

  # ── facades ──────────────────────────────────────────────────────────────────

  @doc "The queues of `domain`, or every queue when `domain` is nil."
  @spec queues(String.t() | nil) :: [Definition.t()] | {:error, :down | :timeout}
  def queues(domain \\ nil),
    do: Kelix.Module.safe_call(__MODULE__, {:queues, domain && String.downcase(domain)})

  @doc """
  Every queue as a `slug@domain` token, sorted — the vocabulary the `slug`
  argument of the `kelictl queue` commands completes to (`values: :queue_refs`
  in `describe_control/0`, resolved on the node by
  `Kelix.Control.module_arg_values/4`). The bare token is the form that binds
  both the slug and its domain in one word (`queue show support@acd.example.com`).
  """
  @spec queue_refs() :: [String.t()]
  def queue_refs() do
    case queues(nil) do
      queues when is_list(queues) ->
        queues |> Enum.map(&"#{&1.slug}@#{&1.domain}") |> Enum.sort()

      _ ->
        []
    end
  end

  @doc """
  The members of the queue `slug` of `domain` as `user@domain` AORs, sorted —
  the vocabulary the `aor` argument of `queue member add|rm|unpause|update`
  completes to once the queue is bound on the line (`values: {:member_aors, ["slug",
  "domain"]}`). Without a queue there is no member to offer: `[]`.
  """
  @spec member_aors(String.t() | nil, String.t() | nil) :: [String.t()]
  def member_aors(slug, domain) when is_binary(slug) and is_binary(domain) do
    case queues(domain) do
      queues when is_list(queues) ->
        case Enum.find(queues, &(&1.slug == String.downcase(slug))) do
          %Definition{} = queue -> queue.members |> Enum.map(& &1.aor) |> Enum.sort()
          nil -> []
        end

      _ ->
        []
    end
  end

  def member_aors(_slug, _domain), do: []

  @doc """
  The peer a script forwards a call to, to hunt in the queue `slug` of the
  context's (ACD) domain (design `docs/design/DESIGN-ACD.md` §5):

      case Kelix.Mod.Queue.peer(sip_ctx, "support") do
        {:ok, peer} -> b2bua_forward(req, peer, false)
        {:error, :unknown_queue} -> b2bua_reply(req, 404, "Not Found")
        {:error, :empty} -> b2bua_reply(req, 480, "Temporarily Unavailable")
      end

  The peer carries `provider: {Kelix.Mod.Queue, {domain, slug}}`, `fork:
  :serial`, `notify_progress: true` and `retry_on: [400..599, 603]`: the
  scenario walks the hunt, the queue decides who rings. `{:error, :down}` when
  the queue is declared but its server is not running, `{:error, :timeout}`
  when it does not answer.

  `retry_on` widens the framework's default (`400..599`) with `603 Decline`:
  the default stops a hunt on a 6xx — a "global" refusal, RFC 3261 §16.7,
  right for one user's phones — but a queue's targets are different agents,
  and a handset that presses Decline sends a 603. Without it the 603 is
  relayed to the caller and the call is cut instead of being offered to the
  next agent; with it the refusal is reported `{:rejected, uri, 603}` and the
  server parks the agent in the call's `tried` round, as for a 486
  (acd-plan.md §4 point 1). `487` stays excluded whatever the peer says
  (the framework's `@never_retry`).

  `opts` may carry `profile:` — an offer profile of `SIP.B2bua.Profile`, set on
  the peer so every attempt the queue drives walks its ladder (a media-relay
  call, `webrtc-gw.exs` style: WebRTC presumed, a 488 walking down to plain
  SIP) — `fallback_on:`, the codes that walk it down (488 by default), and
  `retry_on:`, the codes the hunt moves on for (the default above). Each
  attempt is additionally clamped by the rung member's own `webrtc` flag (the
  `webrtc:` leg opt the queue server stamps, `SIP.B2bua.Profile.attempt_ladder/2`).
  A profile is only meaningful with a media server: the framework refuses it on
  a signalling relay (`profile_needs_media_server`).
  """
  @spec peer(SIP.Context.t() | map(), String.t(), keyword()) ::
          {:ok, %SIP.B2bua.Peer{}} | {:error, :unknown_queue | :empty | :down | :timeout}
  def peer(ctx, slug, opts \\ []) when is_map(ctx) and is_binary(slug) and is_list(opts) do
    case find_server(ctx, slug) do
      {:ok, key} ->
        case Server.peer_check(key) do
          :ok ->
            peer = %SIP.B2bua.Peer{
              provider: {__MODULE__, key},
              fork: :serial,
              notify_progress: true,
              # a 603 Decline is one agent's refusal, not the call's answer:
              # hunt on it like on a 486 (see the moduledoc above)
              retry_on: [400..599, 603]
            }

            {:ok, apply_peer_opts(peer, opts)}

          :empty ->
            {:error, :empty}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  # The offer-policy opts of `peer/3`, applied on the peer the queue builds.
  # Unknown keys are ignored: the opts are a keyword list callers extend.
  defp apply_peer_opts(peer, opts) do
    Enum.reduce(opts, peer, fn
      {:profile, profile}, acc -> %{acc | profile: profile}
      {:fallback_on, codes}, acc -> %{acc | fallback_on: codes}
      {:retry_on, codes}, acc -> %{acc | retry_on: codes}
      {_other, _value}, acc -> acc
    end)
  end

  defp normalize_name(nil), do: nil
  defp normalize_name(s) when is_binary(s), do: s |> String.trim() |> String.downcase()

  # The common dispatch of `peer/2` and `announcement/3`: the key of the queue
  # `slug` of the context's (ACD) domain — `{:ok, key}` when its server runs,
  # `{:error, :unknown_queue}` when the names are unusable or no such queue is
  # declared, `{:error, :down}` when it is declared but its server does not run.
  defp find_server(ctx, slug) do
    domain = normalize_name(Map.get(ctx, :domain))
    slug = normalize_name(slug)
    key = {domain, slug}

    cond do
      not (is_binary(domain) and domain != "" and is_binary(slug) and slug != "") ->
        {:error, :unknown_queue}

      Server.whereis(key) != nil ->
        {:ok, key}

      queue_declared?(domain, slug) ->
        {:error, :down}

      true ->
        {:error, :unknown_queue}
    end
  end

  @doc """
  The announcement figures of the call `callid` waiting in the queue `slug` of
  the context's (ACD) domain (lot A10 of `docs/design/acd-plan.md`; the document
  itself is `docs/kelixip/modules/queue.md`, annex): `{:ok, %{position: …,
  waiting: …, wait: …, estimate: …}}` — position is 1-based, the durations in
  seconds — or `{:error, :unknown_queue | :not_found}`.
  """
  @spec announcement(SIP.Context.t() | map(), String.t(), String.t()) ::
          {:ok,
           %{
             announce: non_neg_integer,
             position: pos_integer,
             waiting: non_neg_integer,
             wait: non_neg_integer,
             estimate: non_neg_integer
           }}
          | {:error, :unknown_queue | :not_found}
  def announcement(ctx, slug, callid) when is_map(ctx) and is_binary(slug) and is_binary(callid) do
    with {:ok, key} <- find_server(ctx, slug), do: Server.announcement(key, callid)
  end

  defp queue_declared?(domain, slug) do
    case queues(domain) do
      list when is_list(list) -> Enum.any?(list, &(&1.slug == slug))
      _ -> false
    end
  end

  # ── agent login (lot A5) ─────────────────────────────────────────────────────

  @doc """
  Log one agent in — the ONE login function of the ACD, called by both login
  scenarios (design §5): `register-agent.exs` after each 200 OK that leaves the
  AOR registered, `subscribe-agent.exs` once the digest proved the subscriber:

      Kelix.Mod.Queue.agent_login(sip_ctx, %SIP.Uri{userpart: "alice", domain: "example.com"})
      Kelix.Mod.Queue.agent_login(sip_ctx, aor, queue: "support")

  Which vector applies is the member's `autologin` flag, not the caller's:

    * `queue: slug` (the SUBSCRIBE vector, `subscribe-agent.exs`) — the queue
      must exist on the context's domain and the AOR be a member of it with
      `autologin: false`. `:ok` when the login is set; `{:error, :unknown_queue}`,
      `{:error, :not_a_member}`, `{:error, :autologin}` (that member's login is
      its REGISTER) otherwise;
    * no `queue:` (the REGISTER vector, `register-agent.exs`) — register =
      login, applied when at least one queue declares the AOR an autologin
      member. `:ok` when it is none — that script runs for every user of the
      domain, and most users are not agents.

  The AOR logged in is always the one proved — by the REGISTER's `To`, by the
  digest — never a `From` or a `P-Asserted-Identity`. Plus the facade errors
  `:down` / `:timeout`.
  """
  @spec agent_login(map(), %SIP.Uri{} | String.t(), keyword()) ::
          :ok
          | {:error, :unknown_queue | :not_a_member | :autologin | :bad_aor | :down | :timeout}
  def agent_login(ctx, aor, opts \\ []) when is_map(ctx) and is_list(opts) do
    with aor when is_binary(aor) <- aor_string(aor) do
      case Keyword.get(opts, :queue) do
        nil ->
          Kelix.Module.safe_call(__MODULE__, {:agent_login_register, aor})

        queue when is_binary(queue) ->
          Kelix.Module.safe_call(
            __MODULE__,
            {:agent_login, normalize_name(Map.get(ctx, :domain)), normalize_name(queue), aor}
          )

        other ->
          {:error, "queue must be a string, got #{inspect(other)}"}
      end
    else
      _ -> {:error, :bad_aor}
    end
  end

  @doc """
  Log one agent out — the counterpart of `agent_login/3`, called by the same
  two scenarios: `subscribe-agent.exs` when the subscription ends (`Expires: 0`,
  expiry, a dead flow — seen as `:subscription_terminated`), `register-agent.exs`
  on an un-REGISTER or when the registration is lost. Idempotent: `:ok`
  whatever the queues hold, and a no-op for a member whose login is the other
  vector's.
  """
  @spec agent_logout(map(), %SIP.Uri{} | String.t(), keyword()) ::
          :ok | {:error, :down | :timeout}
  def agent_logout(ctx, aor, opts \\ []) when is_map(ctx) and is_list(opts) do
    with aor when is_binary(aor) <- aor_string(aor) do
      case Keyword.get(opts, :queue) do
        nil ->
          Kelix.Module.safe_call(__MODULE__, {:agent_logout_register, aor})

        queue when is_binary(queue) ->
          Kelix.Module.safe_call(
            __MODULE__,
            {:agent_logout, normalize_name(Map.get(ctx, :domain)), normalize_name(queue), aor}
          )

        other ->
          {:error, "queue must be a string, got #{inspect(other)}"}
      end
    else
      _ -> {:error, :bad_aor}
    end
  end

  # A `%SIP.Uri{}` or an already-string AOR, as the agents table keys them.
  defp aor_string(%SIP.Uri{userpart: user, domain: domain})
       when is_binary(user) and is_binary(domain),
       do: Agents.normalize("#{user}@#{domain}")

  defp aor_string(aor) when is_binary(aor), do: Agents.normalize(aor)
  defp aor_string(_other), do: nil

  # ── the live view (lot A7) ───────────────────────────────────────────────────

  @doc """
  Subscribe `pid` to the queues of `domain` as they change — kelescope's live
  queue view, through `Kelix.Control.subscribe_queues/2`. Answers
  `{:ok, %{owner: pid, queues: rows}}`, one row per queue as `show` renders
  it plus each member's live `state`, the `waiting` calls with their
  `position`, `wait`, `caller` (the From AOR, `nil` when the request carried
  no usable From) and `offered` (the agent AOR being rung, `nil` while parked),
  and the `active` calls — answered, their caller process still alive — with
  their `caller` (the From AOR), `agent` (the AOR that answered), `wait`
  (seconds from arrival to the answer) and `talk` (seconds since the answer,
  at push time); `pid` then receives `{:kelix_queues, domain, {:upsert, row}}`
  (a whole row, never a diff) at each member state change and each call entering,
  being answered or leaving, and `{:kelix_queues, domain, {:remove, slug}}` when
  a queue is deleted. Plus the facade errors `:down` / `:timeout`.
  """
  @spec subscribe_queues(pid(), String.t()) ::
          {:ok, %{owner: pid(), queues: [map]}} | {:error, :down | :timeout}
  def subscribe_queues(pid, domain) when is_pid(pid) and is_binary(domain),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe_queues, String.downcase(domain), pid})

  @doc "Stop a subscription started by `subscribe_queues/2`."
  @spec unsubscribe_queues(pid(), String.t()) :: :ok | {:error, :down | :timeout}
  def unsubscribe_queues(pid, domain) when is_pid(pid) and is_binary(domain),
    do: Kelix.Module.safe_call(__MODULE__, {:unsubscribe_queues, String.downcase(domain), pid})

  # ── the export events (lots Q2/Q3 of acd-queuemetric.md) ────────────────────

  @doc """
  Subscribe `pid` to the call-lifecycle events of every queue — the QueueMetrics
  export of `docs/design/acd-queuemetric.md` (lot Q2). `pid` then receives
  `{:kelix_queue_call, {domain, slug}, event}` for each call entering a queue
  (`{:enter, …}`), offered to an agent (`{:offer, …}`), and each outcome
  (`{:ring_no_answer, …}`, `{:ring_rejected, …}`, `{:connected, …}`,
  `{:completed, …}`, `{:abandoned, …}`), each carrying its wall-clock `at`
  (epoch seconds) and its durations in seconds. The subscription dies with
  `pid` (monitored). Plus the facade errors `:down` / `:timeout`.
  """
  @spec subscribe_call_events(pid()) :: :ok | {:error, :down | :timeout}
  def subscribe_call_events(pid) when is_pid(pid),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe_export, pid, :calls})

  @doc """
  Subscribe `pid` to the agent events — the QueueMetrics export (lot Q3).
  `pid` then receives `{:kelix_queue_agent, event}`: `{:state_changed, %{aor,
  at}}` whenever a member's row in the agents table changes (the subscriber
  reads the table and edge-detects login / pause / wrap-up transitions),
  `{:autopause, %{key, aor, at}}` when a queue's own pause flag is set on a
  member, and `{:unautopause, %{key, aor, at}}` when it is lifted. The
  subscription dies with `pid` (monitored). Plus the facade errors `:down` /
  `:timeout`.
  """
  @spec subscribe_agent_events(pid()) :: :ok | {:error, :down | :timeout}
  def subscribe_agent_events(pid) when is_pid(pid),
    do: Kelix.Module.safe_call(__MODULE__, {:subscribe_export, pid, :agents})

  # ── SIP.B2bua.TargetProvider (the queue drives the hunt, decision 1) ─────────

  @impl SIP.B2bua.TargetProvider
  def next_target(server, call, req), do: Server.next_target(server, call, req)

  @impl SIP.B2bua.TargetProvider
  def attempt_ended(server, call, outcome), do: Server.attempt_ended(server, call, outcome)

  @doc """
  Drop what a deleted domain held: the queues of an ACD domain, and the members
  whose AOR is on a users' domain — removed from every queue. `domain` is the
  canonical name, used as is: the domain is no longer served when this runs.
  `{:ok, %{queues: n, members: m}}`, or a facade error.
  """
  @spec purge_domain(String.t()) :: {:ok, map} | {:error, term}
  def purge_domain(domain) when is_binary(domain),
    do: Kelix.Module.safe_call(__MODULE__, {:purge_domain, domain})

  # ── service ──────────────────────────────────────────────────────────────────

  def start_link(config), do: GenServer.start_link(__MODULE__, config, name: __MODULE__)

  @impl GenServer
  def init(config) do
    {file, queues} = restore(Map.get(config, "queue_file"))

    state = %{
      file: file,
      poll_ms: Map.get(config, "poll_ms", @default_poll_ms),
      queues: %{},
      # {domain, slug} => the queue server's pid
      servers: %{},
      # monitor of the presence module, for the queues' own reports (lot A5)
      presence_mon: nil,
      # {domain, slug} => the last presence state reported for the queue
      # (:available | :busy | :absent) — only a change is reported
      presence_states: %{},
      # the members' presence domains this service is subscribed to (lot A9:
      # an `open` publication with no pausing activity lifts the autopause flag)
      presence_domains: MapSet.new(),
      # monitor of the sip_servers module, for the external members' proxies
      # (acd-proxy-exterieur.md)
      sip_servers_mon: nil,
      # the queue domains this service is subscribed to for sip_servers pushes
      sip_servers_domains: MapSet.new(),
      # the live-view subscribers (lot A7): pid => %{mon: ref, domains: MapSet}
      subs: %{},
      # the export subscribers (lots Q2/Q3 of acd-queuemetric.md):
      # pid => %{mon: ref, calls: bool, agents: bool}
      export_subs: %{}
    }

    state = %{state | queues: queues}
    Process.send_after(self(), :sweep, @sweep_ms)
    {:ok, sync(%{state | queues: %{}}, state)}
  end

  @impl GenServer
  def handle_call({:queues, domain}, _from, state) do
    {:reply, list(state, domain), state}
  end

  def handle_call({:control, command, args}, _from, state) do
    case control(command, args, state) do
      {:ok, result, new_state} ->
        new_state = state |> sync(new_state) |> persist()
        {:reply, {:ok, result}, push_queue_changes(state, new_state)}

      {:ok, result} ->
        {:reply, {:ok, result}, state}

      {:error, _} = error ->
        {:reply, error, state}
    end
  end

  # ── the live view (lot A7): subscribers and the push ─────────────────────────

  def handle_call({:subscribe_queues, domain, pid}, _from, state) when is_pid(pid) do
    mon = Process.monitor(pid)

    subs =
      Map.update(state.subs, pid, %{mon: mon, domains: MapSet.new([domain])}, fn sub ->
        %{sub | mon: mon, domains: MapSet.put(sub.domains, domain)}
      end)

    state = %{state | subs: subs}

    rows =
      state.queues
      |> Enum.filter(fn {{d, _slug}, _q} -> d == domain end)
      |> Enum.sort_by(fn {{_d, slug}, _q} -> slug end)
      |> Enum.map(fn {key, _q} -> row_of(state, key) end)

    {:reply, {:ok, %{owner: self(), queues: rows}}, state}
  end

  # the export subscribers (lots Q2/Q3 of acd-queuemetric.md): one monitored
  # subscription per pid, to the call events, the agent events, or both
  def handle_call({:subscribe_export, pid, kind}, _from, state) when is_pid(pid) do
    sub =
      case Map.get(state.export_subs, pid) do
        nil ->
          %{mon: Process.monitor(pid), calls: false, agents: false}

        %{mon: mon} = sub ->
          %{sub | mon: mon}
      end

    sub = Map.put(sub, kind, true)
    {:reply, :ok, %{state | export_subs: Map.put(state.export_subs, pid, sub)}}
  end

  def handle_call({:unsubscribe_queues, domain, pid}, _from, state) when is_pid(pid) do
    state =
      case Map.get(state.subs, pid) do
        nil ->
          state

        %{mon: mon, domains: domains} = sub ->
          domains = MapSet.delete(domains, domain)

          if MapSet.size(domains) == 0 do
            Process.demonitor(mon, [:flush])
            %{state | subs: Map.delete(state.subs, pid)}
          else
            put_in(state.subs[pid], %{sub | domains: domains})
          end
      end

    {:reply, :ok, state}
  end

  def handle_call({:purge_domain, domain}, _from, state) do
    domain = String.downcase(domain)

    {gone, kept} = Enum.split_with(state.queues, fn {{d, _slug}, _q} -> d == domain end)
    gone_keys = Enum.map(gone, &elem(&1, 0))

    {new_queues, removed_members} =
      Enum.reduce(kept, {state.queues, 0}, fn {key, queue}, {queues, acc} ->
        members = Enum.reject(queue.members, fn m -> Member.domain(m) == domain end)
        removed = length(queue.members) - length(members)

        if removed > 0 do
          {Map.put(queues, key, %Definition{queue | members: members}), acc + removed}
        else
          {queues, acc}
        end
      end)

    new_state = %{state | queues: Map.drop(new_queues, gone_keys)}

    Logger.info(
      module: __MODULE__,
      message:
        "domain #{domain} purged: #{length(gone_keys)} queue(s) deleted, " <>
          "#{removed_members} member(s) removed"
    )

    {:reply, {:ok, %{queues: length(gone_keys), members: removed_members}},
     state |> sync(new_state) |> persist()}
  end

  # ── agent login (lot A5) ─────────────────────────────────────────────────────

  # The SUBSCRIBE path: the queue names the agent, and the member's mode must
  # be the SUBSCRIBE one — a member declared autologin logs in by REGISTER.
  def handle_call({:agent_login, domain, slug, aor}, _from, state) do
    case Map.get(state.queues, {domain, slug}) do
      nil ->
        {:reply, {:error, :unknown_queue}, state}

      %Definition{} = queue ->
        case Enum.find(queue.members, &(&1.aor == aor)) do
          nil ->
            {:reply, {:error, :not_a_member}, state}

          %Member{autologin: true} ->
            {:reply, {:error, :autologin}, state}

          %Member{} ->
            {:reply, subscribe_login_reply(Agents.login(aor)), state}
        end
    end
  end

  def handle_call({:agent_logout, domain, slug, aor}, _from, state) do
    reply =
      case Map.get(state.queues, {domain, slug}) do
        %Definition{} = queue ->
          case Enum.find(queue.members, &(&1.aor == aor)) do
            # an autologin member's login is its REGISTER's: a SUBSCRIBE ending
            # does not log it out
            %Member{autologin: false} -> Agents.logout(aor)
            _other -> :ok
          end

        nil ->
          :ok
      end

    {:reply, reply, state}
  end

  # The REGISTER path (register = login): applies when at least one queue
  # declares the AOR an autologin member. For anyone else this is a no-op —
  # register-agent.exs runs for every user of the domain.
  def handle_call({:agent_login_register, aor}, _from, state) do
    reply =
      if autologin_member?(state, aor), do: Agents.login(aor), else: :ok

    {:reply, reply, state}
  end

  def handle_call({:agent_logout_register, aor}, _from, state) do
    reply =
      if autologin_member?(state, aor), do: Agents.logout(aor), else: :ok

    {:reply, reply, state}
  end

  defp subscribe_login_reply(:ok), do: :ok
  defp subscribe_login_reply({:error, :unknown_member}), do: {:error, :not_a_member}
  defp subscribe_login_reply({:error, reason}), do: {:error, reason}

  defp autologin_member?(state, aor) do
    Enum.any?(state.queues, fn {_key, queue} ->
      Enum.any?(queue.members, &(&1.aor == aor and &1.autologin))
    end)
  end

  # ── the queues' own presence (lot A5) ────────────────────────────────────────

  @impl GenServer
  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    cond do
      # a live-view subscriber went away (lot A7): its subscription ends with it
      match?(%{mon: ^ref}, Map.get(state.subs, pid)) ->
        {:noreply, %{state | subs: Map.delete(state.subs, pid)}}

      # an export subscriber went away (lots Q2/Q3): its subscription ends with it
      match?(%{mon: ^ref}, Map.get(state.export_subs, pid)) ->
        {:noreply, %{state | export_subs: Map.delete(state.export_subs, pid)}}

      # presence restarted: every report AND every panel subscription went with
      # it — say the queues again, and subscribe the members' domains again
      state.presence_mon == ref ->
        st = %{state | presence_mon: nil, presence_domains: MapSet.new(), presence_states: %{}}
        {:noreply, st |> ensure_presence_subscriptions() |> report_presence()}

      # sip_servers restarted: every subscription went with it — subscribe
      # again, and re-sync the external members off the fresh snapshots
      state.sip_servers_mon == ref ->
        st = %{state | sip_servers_mon: nil, sip_servers_domains: MapSet.new()}
        {:noreply, ensure_sip_servers_subscriptions(st)}

      true ->
        {:noreply, state}
    end
  end

  # a member's row changed (login, presence, dialogs): push the row of every
  # queue it belongs to — and lift the queue's autopause flag when the agent
  # publishes `open` with no pausing activity (lot A9): a live publication ranks
  # above the flag, so the flag is what goes. Lot Q3: the change is forwarded
  # to the export subscribers, which read the agents table and edge-detect the
  # transitions, and each lifted flag is exported as an unautopause.
  def handle_info({:agent_changed, aor}, state) do
    {new_state, lifted} = lift_autopause(state, aor)

    state =
      if lifted != [],
        do: state |> sync(new_state) |> persist(),
        else: state

    state = emit_unautopause(state, lifted, aor)
    forward_agent_event(state, {:state_changed, %{aor: aor, at: System.system_time(:second)}})

    state.queues
    |> Enum.filter(fn {_key, queue} -> Enum.any?(queue.members, &(&1.aor == aor)) end)
    |> Enum.each(fn {key, _queue} -> push_upsert(state, key) end)

    # the agent's change may move his queues' presence state (login, pause,
    # dialog, wrap-up): re-evaluate — only a changed state is reported
    {:noreply, report_presence(state)}
  end

  # a queue server's call-lifecycle event (lot Q2 of acd-queuemetric.md):
  # forwarded to the export subscribers as `{:kelix_queue_call, key, event}`
  def handle_info({:queue_call_event, key, event}, state) do
    for {pid, %{calls: true}} <- state.export_subs, do: send(pid, {:kelix_queue_call, key, event})
    {:noreply, state}
  end

  # a queue server rang an agent out on a queue with autopause on (lot A9): the
  # flag is the queue's and lives in the state file, so the service is the one that
  # sets it, persists it and re-syncs the server (whose distribution then
  # skips the agent).
  def handle_info({:autopause, key, aor}, state) do
    case Map.get(state.queues, key) do
      %Definition{autopause: true} = queue ->
        if Enum.any?(queue.members, &(&1.aor == aor and not &1.autopaused)) do
          members = Member.set_autopaused(queue.members, aor, true)
          new_state = put(state, %Definition{queue | members: members})

          Logger.info(
            module: __MODULE__,
            message: "queue #{name(queue)}: #{aor} autopaused (let a call ring out)"
          )

          # lot Q3: the queue's own pause flag is exported as a PAUSE
          {:noreply, state |> sync(new_state) |> persist() |> emit_autopause(key, aor)}
        else
          {:noreply, state}
        end

      _ ->
        {:noreply, state}
    end
  end

  # a queue's waiting calls changed (a call entered or left): push its row
  def handle_info({:queue_changed, key}, state) do
    if Map.has_key?(state.queues, key), do: push_upsert(state, key)
    {:noreply, state}
  end

  # Lot A9: a presentity of a members' domain was pushed. A re-publication that
  # changes nothing does not reach the agents table's notification, so the
  # service reads the panel itself: an autopaused member who is `open` with no
  # pausing activity gets its flag lifted. Lot Q3: each lifted flag is exported
  # as an unautopause.
  def handle_info({:kelix_presence, domain, {:upsert, row}}, state) do
    aor = Agents.normalize("#{row.aor}@#{domain}")
    {new_state, lifted} = lift_autopause(state, aor)

    if lifted != [] do
      {:noreply, state |> sync(new_state) |> persist() |> emit_unautopause(lifted, aor)}
    else
      {:noreply, state}
    end
  end

  def handle_info({:kelix_presence, _domain, {:remove, _user}}, state), do: {:noreply, state}

  # a sip server of a queue's domain changed: re-compute the external members'
  # `invalid` reasons and re-assert their AOR attachments (acd-proxy-exterieur.md)
  def handle_info({:kelix_sip_servers, domain, {:upsert, _row}}, state) do
    if MapSet.member?(state.sip_servers_domains, domain),
      do: {:noreply, resync_external(state, domain)},
      else: {:noreply, state}
  end

  def handle_info({:kelix_sip_servers, domain, {:remove, _slug}}, state) do
    if MapSet.member?(state.sip_servers_domains, domain),
      do: {:noreply, resync_external(state, domain)},
      else: {:noreply, state}
  end

  def handle_info({:kelix_sip_servers, _domain, {:alarm, _alarm}}, state), do: {:noreply, state}

  # presence not up yet, or a report refused: try again shortly
  def handle_info(:report_presence, state), do: {:noreply, report_presence(state)}

  # a queue's server is `restart: :temporary`: bring back one that crashed
  def handle_info(:sweep, state) do
    Process.send_after(self(), :sweep, @sweep_ms)

    {:noreply,
     state
     |> sweep_servers()
     |> ensure_presence_subscriptions()
     |> ensure_sip_servers_subscriptions()}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  # Lot A9, the other lifting: the agent published `open` with no pausing
  # activity — read from the presence panel with the same two readings of the
  # document the agents table uses (`available?/1`, `pause?/1`). Returns the
  # state with the flags lifted, and the list of the queue keys whose flag was
  # lifted (lot Q3 exports each lifting as an unautopause). The document
  # is read per queue: an external member's presence lives on its queue's
  # domain, where its proxy reports it (acd-proxy-exterieur.md), a local one's
  # on its own AOR's domain.
  defp lift_autopause(state, aor) do
    {user, own_domain} = Agents.split_aor(aor)

    Enum.reduce(state.queues, {state, []}, fn {key, queue}, {st, lifted} ->
      case Enum.find(queue.members, &(&1.aor == aor and &1.autopaused)) do
        nil ->
          {st, lifted}

        %Member{} = member ->
          domain = if Member.external?(member), do: queue.domain, else: own_domain

          with true <- is_binary(domain),
               %SIP.Presence.Doc{} = doc <- Presence.state_of(domain, {user, "presence"}),
               true <- SIP.Presence.Doc.available?(doc),
               false <- SIP.Presence.Doc.pause?(doc) do
            members = Member.set_autopaused(queue.members, aor, false)
            {put(st, %Definition{queue | members: members}), [key | lifted]}
          else
            _ -> {st, lifted}
          end
      end
    end)
  end

  # ── the export events (lots Q2/Q3 of acd-queuemetric.md) ────────────────────

  # One agent event to the export subscribers as `{:kelix_queue_agent, event}`.
  defp forward_agent_event(state, event) do
    for {pid, %{agents: true}} <- state.export_subs, do: send(pid, {:kelix_queue_agent, event})
    state
  end

  # The queue's own pause flag was set on a member (lot A9) — exported as a
  # PAUSE with the autopause code (lot Q3). The flag lives in the definition,
  # invisible in the agents table, so the service emits the event explicitly.
  defp emit_autopause(state, key, aor) do
    forward_agent_event(state, {:autopause, %{key: key, aor: aor, at: System.system_time(:second)}})
  end

  # The queue's own pause flag was lifted on a member — one UNAUTOPAUSE per
  # lifted queue (lot Q3).
  defp emit_unautopause(state, keys, aor) do
    at = System.system_time(:second)

    Enum.each(keys, fn key ->
      forward_agent_event(state, {:unautopause, %{key: key, aor: aor, at: at}})
    end)

    state
  end

  defp ensure_presence_mon(%{presence_mon: nil} = state) do
    case Process.whereis(Presence) do
      nil -> state
      pid -> %{state | presence_mon: Process.monitor(pid)}
    end
  end

  defp ensure_presence_mon(state), do: state

  # The queues state their presence on the queue module's authority (lot A5),
  # driven by their agents rather than by the queue's existence: `open` while
  # one member can take a call, `open` + RPID `busy` while none can but at
  # least one is still logged in (pause, wrap-up, ringing included), `closed`
  # when no member is logged in at all. Only a change of the mapped state is
  # reported — mcu_presence's pattern — and a presence restart wiped every
  # report, so its DOWN handler clears `presence_states` and says every queue
  # again. A deleted queue withdraws its report (nil), in sync.
  defp report_presence(state) do
    state = ensure_presence_mon(state)
    now = System.monotonic_time(:millisecond)

    {results, state} =
      Enum.map_reduce(state.queues, state, fn {key, queue}, acc ->
        desired = queue_presence(queue, now)

        if Map.get(acc.presence_states, key) == desired do
          {:ok, acc}
        else
          case report_queue(key, presence_doc(key, desired)) do
            :ok ->
              {:ok, %{acc | presence_states: Map.put(acc.presence_states, key, desired)}}

            error ->
              # not reported: the state stays unrecorded, so the retry says it
              {error, acc}
          end
        end
      end)

    if Enum.all?(results, &(&1 == :ok)) do
      state
    else
      Process.send_after(self(), :report_presence, @presence_retry_ms)
      state
    end
  end

  # The presence state of one queue, read off the agents table: `available`
  # while one member can take a call (the server's own fold, Server.available?/3),
  # `busy` while none can but at least one is still logged in, `absent` when no
  # member is logged in at all. An `invalid` external member counts for neither.
  defp queue_presence(%Definition{} = queue, now) do
    rows =
      for member <- queue.members,
          row = Agents.member(member.aor),
          row != nil,
          is_nil(row.invalid),
          do: {member, row}

    cond do
      Enum.any?(rows, fn {member, row} -> Server.available?(member, row, now) end) -> :available
      Enum.any?(rows, fn {_member, row} -> row.logged_in end) -> :busy
      true -> :absent
    end
  end

  defp presence_doc({domain, slug}, :available),
    do: SIP.Presence.Doc.new("sip:#{slug}@#{domain}", :open)

  defp presence_doc({domain, slug}, :busy),
    do: SIP.Presence.Doc.new("sip:#{slug}@#{domain}", :open, activity: :busy)

  defp presence_doc({domain, slug}, :absent),
    do: SIP.Presence.Doc.new("sip:#{slug}@#{domain}", :closed)

  defp report_queue({domain, slug}, doc) do
    case Presence.report(domain, slug, :queue, doc) do
      :ok ->
        :ok

      {:error, :down} ->
        # not up (yet): retried by :report_presence, silently
        {:error, :down}

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "presence of queue #{slug}@#{domain} not reported (#{inspect(reason)})"
        )

        {:error, reason}
    end
  end

  # ── commands ─────────────────────────────────────────────────────────────────

  defp control("create", args, state) do
    with {:ok, queue} <- Definition.build(args),
         :ok <- known_domain(queue.domain),
         :ok <- absent(state, queue) do
      log("created", queue)
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("list", args, state) do
    domain = args["domain"] && String.downcase(args["domain"])
    {:ok, for(queue <- list(state, domain), do: listed(queue))}
  end

  defp control("show", args, state) do
    with {:ok, queue} <- fetch(state, args), do: {:ok, Definition.public(queue)}
  end

  defp control("update", args, state) do
    with {:ok, current} <- fetch(state, args),
         {:ok, queue} <- Definition.build(Map.drop(args, ["domain", "slug"]), current),
         :ok <- known_domain(queue.domain) do
      log("updated", queue)
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("delete", args, state) do
    with {:ok, queue} <- fetch(state, args) do
      log("deleted", queue)

      {:ok, %{domain: queue.domain, slug: queue.slug, deleted: true},
       %{state | queues: Map.delete(state.queues, key(queue))}}
    end
  end

  defp control("member add", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, member} <- Member.parse(args["aor"], args),
         :ok <- member_domain_known(member),
         :ok <- member_absent(queue, member) do
      queue = %Definition{queue | members: Enum.uniq(queue.members ++ [member])}
      Logger.info(module: __MODULE__, message: "member #{member.aor} added to #{name(queue)}")
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  # Edit a member's own fields — autologin, webrtc, ext_proxy1, ext_proxy2 — the
  # AOR and the autopause flag never change, and the fields not given are kept. The
  # sync that follows re-computes the `invalid` reasons and moves the AOR
  # attachments to the proxies the member now declares
  # (acd-proxy-exterieur.md).
  defp control("member update", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, %Member{aor: aor}} <- Member.parse(args["aor"]),
         {:ok, old} <- fetch_member(queue, aor),
         {:ok, member} <- Member.update(old, args) do
      members = Enum.map(queue.members, fn m -> if m.aor == aor, do: member, else: m end)
      queue = %Definition{queue | members: members}

      Logger.info(
        module: __MODULE__,
        message: "member #{member.aor} updated in #{name(queue)}"
      )

      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("member rm", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, member} <- Member.parse(args["aor"]) do
      if Enum.any?(queue.members, &(&1.aor == member.aor)) do
        queue = %Definition{queue | members: Enum.reject(queue.members, &(&1.aor == member.aor))}

        Logger.info(
          module: __MODULE__,
          message: "member #{member.aor} removed from #{name(queue)}"
        )

        {:ok, Definition.public(queue), put(state, queue)}
      else
        {:error, :not_found}
      end
    end
  end

  # Lot A9: lift the queue's own pause flag of one member, kept in the state
  # file. The agent is offered calls again from the next poll.
  defp control("member unpause", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, member} <- Member.parse(args["aor"]) do
      if Enum.any?(queue.members, &(&1.aor == member.aor and &1.autopaused)) do
        members = Member.set_autopaused(queue.members, member.aor, false)
        queue = %Definition{queue | members: members}

        Logger.info(
          module: __MODULE__,
          message: "member #{member.aor} unpaused in #{name(queue)}"
        )

        # lot Q3: the lifted flag is exported as an UNAUTOPAUSE
        state = emit_unautopause(state, [key(queue)], member.aor)
        {:ok, Definition.public(queue), put(state, queue)}
      else
        {:error, :not_found}
      end
    end
  end

  defp control(command, _args, _state), do: {:error, {:unknown_command, command}}

  # ── rules ────────────────────────────────────────────────────────────────────

  # A queue names its (ACD) domain, and a member a full AOR: neither is useful on
  # a domain the node does not serve. Without the domain table (a unit test)
  # there is nothing to check.
  defp known_domain(domain) when is_binary(domain) do
    if Process.whereis(Kelix.Domains) do
      nominal = Kelix.Domains.nominal(domain)

      if Enum.any?(Kelix.Domains.current().domains, &(&1.name == nominal)),
        do: :ok,
        else: {:error, :unknown_domain}
    else
      :ok
    end
  end

  defp known_domain(_), do: {:error, :unknown_domain}

  defp absent(state, queue) do
    if Map.has_key?(state.queues, key(queue)), do: {:error, :exists}, else: :ok
  end

  defp member_absent(queue, member) do
    if Enum.any?(queue.members, &(&1.aor == member.aor)), do: {:error, :exists}, else: :ok
  end

  defp fetch_member(queue, aor) do
    case Enum.find(queue.members, &(&1.aor == aor)) do
      nil -> {:error, :not_found}
      member -> {:ok, member}
    end
  end

  # A local member lives on a domain this node serves. An external one sits
  # behind a proxy of the queue's domain: its AOR's domain is the proxy's to
  # serve, not ours, and is checked against the proxy's claims at the sync
  # (acd-proxy-exterieur.md) — the member is added either way.
  defp member_domain_known(%Member{} = member) do
    if Member.external?(member), do: :ok, else: known_domain(Member.domain(member))
  end

  # ── state ────────────────────────────────────────────────────────────────────

  defp key(%Definition{domain: d, slug: s}), do: {d, s}
  defp name(%Definition{} = q), do: "#{q.slug}@#{q.domain}"

  defp fetch(state, args) do
    with d when is_binary(d) <- args["domain"],
         s when is_binary(s) <- args["slug"],
         %Definition{} = queue <- Map.get(state.queues, {String.downcase(d), String.downcase(s)}) do
      {:ok, queue}
    else
      _ -> {:error, :not_found}
    end
  end

  defp put(state, queue), do: %{state | queues: Map.put(state.queues, key(queue), queue)}

  defp list(state, domain) do
    state.queues
    |> Map.values()
    |> Enum.filter(&(is_nil(domain) or &1.domain == domain))
    |> Enum.sort_by(&{&1.domain, &1.slug})
  end

  # A list entry: the definition's identifying fields, with the member count.
  defp listed(%Definition{} = q) do
    %{domain: q.domain, slug: q.slug, strategy: q.strategy, members: length(q.members)}
  end

  defp log(what, queue) do
    Logger.info(module: __MODULE__, message: "queue #{name(queue)} #{what}")
  end

  # Bring the server processes and the agents table in line with a new set of
  # queues: a queue added or changed is started or told, a queue gone is stopped,
  # and the members the queues declare are handed to the agents table — with the
  # reading map of the external ones (acd-proxy-exterieur.md).
  defp sync(old, new) do
    {gone, changed} = diff_queues(old, new)

    {aors, external} = member_reading(new)

    case Agents.sync_members(aors, external) do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "agents table not synced (#{inspect(reason)})"
        )
    end

    for key <- gone,
        pid = Map.get(old.servers, key),
        is_pid(pid),
        do: DynamicSupervisor.terminate_child(@children, pid)

    new = %{new | servers: Map.drop(new.servers, gone)}

    new = Enum.reduce(changed, new, fn key, acc -> start_or_update_server(acc, key) end)

    # The queues state their presence (lot A5): the deleted ones withdraw
    # theirs, the living ones say their agents' state — again, so a presence
    # that came up after this module hears them too.
    Enum.each(gone, &report_queue(&1, nil))
    new = %{new | presence_states: Map.drop(new.presence_states, gone)}
    new = ensure_presence_subscriptions(new)
    new = ensure_sip_servers_subscriptions(new)
    new = sync_external(old, new)
    report_presence(new)
  end

  # The members' AORs, and the reading map of the external ones: `%{aor =>
  # queue domain}` — the domain an external member's presence is read on,
  # where its proxy reports it (acd-proxy-exterieur.md).
  defp member_reading(state) do
    aors = for {_key, queue} <- state.queues, member <- queue.members, do: member.aor

    external =
      for {_key, queue} <- state.queues,
          member <- queue.members,
          Member.external?(member),
          into: %{},
          do: {member.aor, queue.domain}

    {aors, external}
  end

  # The external members' runtime reading, recomputed at every sync
  # (acd-proxy-exterieur.md): the AOR attachments to the proxies — added when a
  # couple (queue domain, slug, AOR) appears, removed when no member of any
  # queue references it any more — and the `invalid` reason of each external
  # member, pushed to the agents table.
  defp sync_external(old, new) do
    desired = attachments(new)
    previous = attachments(old)

    for {domain, slug, aor} <- MapSet.difference(desired, previous),
        do: attach_aor(domain, slug, aor)

    for {domain, slug, aor} <- MapSet.difference(previous, desired),
        do: detach_aor(domain, slug, aor)

    resync_external(new)
  end

  # Recompute the `invalid` reasons and re-assert the AOR attachments of the
  # external members — of every queue, or of one domain's when a sip_servers
  # push names it. Re-asserting is what brings back an AOR an operator removed
  # by hand while a member still wants it (decision E4).
  defp resync_external(state, domain \\ nil) do
    for {_key, queue} <- state.queues,
        is_nil(domain) or queue.domain == domain,
        member <- queue.members,
        Member.external?(member) do
      Agents.set_invalid(member.aor, invalid_reason(queue, member))

      for slug <- [member.ext_proxy1, member.ext_proxy2], is_binary(slug) do
        attach_aor(queue.domain, slug, member.aor)
      end
    end

    state
  end

  # The (queue domain, proxy slug, AOR) couples the external members declare.
  defp attachments(state) do
    for {_key, queue} <- state.queues,
        member <- queue.members,
        Member.external?(member),
        slug <- [member.ext_proxy1, member.ext_proxy2],
        is_binary(slug),
        into: MapSet.new(),
        do: {queue.domain, slug, member.aor}
  end

  # Attaching and detaching go through the sip_servers control, idempotent; a
  # server that is not there is not an error here — the member is `invalid`,
  # and the sync says so.
  defp attach_aor(domain, slug, aor) do
    SipServers.handle_control("aor.add", %{"domain" => domain, "slug" => slug, "aor" => aor})
    :ok
  end

  defp detach_aor(domain, slug, aor) do
    SipServers.handle_control("aor.rm", %{"domain" => domain, "slug" => slug, "aor" => aor})
    :ok
  end

  # Why an external member is `invalid`, or nil when at least one of its
  # declared proxies is right: a slug must name a `sip-proxy` of the queue's
  # domain whose claims cover the AOR's domain (acd-proxy-exterieur.md). The
  # member is valid when ONE proxy covers — the other is the fallback, tried
  # at call time — because the sip_servers rules refuse two proxies of a
  # domain sharing a claim, so two proxies cannot both cover the same AOR
  # domain. Computed at the sync, never at the addition — a proxy created
  # later makes the member valid by itself.
  defp invalid_reason(queue, member) do
    {_user, aor_domain} = Agents.split_aor(member.aor)
    slugs = Enum.reject([member.ext_proxy1, member.ext_proxy2], &is_nil/1)

    if Enum.any?(slugs, &SipServers.proxy_covers?(queue.domain, &1, aor_domain)) do
      nil
    else
      Enum.find_value(slugs, "no proxy declared", fn slug ->
        proxy_invalid_reason(queue.domain, slug, aor_domain)
      end)
    end
  end

  defp proxy_invalid_reason(domain, slug, aor_domain) do
    servers =
      case SipServers.servers(domain) do
        list when is_list(list) -> list
        _error -> []
      end

    case Enum.find(servers, &(&1.slug == slug)) do
      nil ->
        "proxy '#{slug}' not found in domain #{domain}"

      %Kelix.Mod.SipServers.Server{type: type} when type != "sip-proxy" ->
        "proxy '#{slug}' is a #{type} server, not a sip-proxy"

      %Kelix.Mod.SipServers.Server{} = server ->
        if aor_domain in Kelix.Mod.SipServers.Server.claims(server) do
          nil
        else
          "proxy '#{slug}' does not claim #{aor_domain}"
        end
    end
  end

  # Start the server of one queue when it does not run, tell the running one
  # its new definition otherwise. Used by the sync of a changed queue.
  defp start_or_update_server(state, key) do
    case Server.whereis(key) do
      pid when is_pid(pid) ->
        Server.update(key, Map.fetch!(state.queues, key), state.poll_ms)
        %{state | servers: Map.put(state.servers, key, pid)}

      nil ->
        start_server(state, key)
    end
  end

  defp start_server(state, key) do
    spec =
      Supervisor.child_spec(
        {Server, key: key, definition: Map.fetch!(state.queues, key), poll_ms: state.poll_ms},
        restart: :temporary
      )

    case DynamicSupervisor.start_child(@children, spec) do
      {:ok, pid} -> %{state | servers: Map.put(state.servers, key, pid)}
      _ -> state
    end
  end

  # A queue's server is `restart: :temporary` (its child_spec): the supervisor
  # does not bring a crashed one back, only the next change does — and a queue
  # whose definitions do not change would answer `:down` for good. The sweep
  # starts a missing server again.
  defp sweep_servers(state) do
    Enum.reduce(Map.keys(state.queues), state, fn key, st ->
      if Server.whereis(key) == nil, do: start_server(st, key), else: st
    end)
  end

  # Subscribe the panel of every domain a member lives on (lot A9): the push is
  # what tells this service an autopaused agent published `open` again. An
  # external member's panel is its queue's domain — where its proxy reports it
  # (acd-proxy-exterieur.md) —, not its AOR's domain, which this node may not
  # serve at all.
  defp ensure_presence_subscriptions(state) do
    wanted =
      (for {_key, queue} <- state.queues,
           member <- queue.members,
           domain =
             String.downcase(
               Kelix.Domains.nominal(
                 if Member.external?(member), do: queue.domain, else: Member.domain(member)
               )
             ),
           do: domain)
      |> Enum.uniq()
      |> MapSet.new()

    Enum.reduce(MapSet.difference(wanted, state.presence_domains), state, fn domain, st ->
      case Presence.subscribe_presentities(domain, self()) do
        {:ok, _rows} -> %{st | presence_domains: MapSet.put(st.presence_domains, domain)}
        {:error, _reason} -> st
      end
    end)
  end

  # Subscribe to the sip_servers pushes of every queue domain: a proxy created,
  # changed or deleted re-computes the external members' `invalid` reasons and
  # re-asserts their AOR attachments (acd-proxy-exterieur.md). The service is
  # monitored and subscribed again after a :DOWN, as the facade documents; a
  # fresh subscription re-syncs the domain at once, since the snapshot it
  # answers replaces the pushes that were missed.
  defp ensure_sip_servers_subscriptions(state) do
    state = ensure_sip_servers_mon(state)

    wanted = for {_key, queue} <- state.queues, into: MapSet.new(), do: queue.domain

    Enum.reduce(MapSet.difference(wanted, state.sip_servers_domains), state, fn domain, st ->
      case SipServers.subscribe_sip_servers(self(), domain) do
        {:ok, _snapshot} ->
          st = %{st | sip_servers_domains: MapSet.put(st.sip_servers_domains, domain)}
          resync_external(st, domain)

        {:error, _reason} ->
          st
      end
    end)
  end

  defp ensure_sip_servers_mon(%{sip_servers_mon: nil} = state) do
    case Process.whereis(SipServers) do
      nil -> state
      pid -> %{state | sip_servers_mon: Process.monitor(pid)}
    end
  end

  defp ensure_sip_servers_mon(state), do: state

  # ── the live-view push (lot A7) ─────────────────────────────────────────────

  # The queues that left and the ones that changed between two states — the
  # sync and the live-view push read the same diff.
  defp diff_queues(old, new) do
    gone = Map.keys(old.queues) -- Map.keys(new.queues)
    changed = for {key, queue} <- new.queues, Map.get(old.queues, key) != queue, do: key
    {gone, changed}
  end

  # After a control command: the queues gone push `:remove`, the ones added or
  # changed push their whole row.
  defp push_queue_changes(old, new) do
    {gone, changed} = diff_queues(old, new)

    Enum.each(gone, &push_remove(new, &1))
    Enum.each(changed, &push_upsert(new, &1))
    new
  end

  defp push_upsert(state, key), do: push_to_subs(state, elem(key, 0), {:upsert, row_of(state, key)})
  defp push_remove(state, {domain, slug}), do: push_to_subs(state, domain, {:remove, slug})

  # The row of one queue: the server's when it runs (it holds the waiting
  # calls), the definition's plus the agents table's otherwise.
  defp row_of(state, key) do
    case Server.whereis(key) do
      nil -> base_row(Map.fetch!(state.queues, key))
      _pid -> Server.row(key)
    end
  end

  # The row of a queue whose server is down: the definition's plus the same
  # member rows the server answers (an autopaused member reads as `:paused`
  # there too), an empty waiting list and no active call.
  defp base_row(%Definition{} = queue) do
    queue
    |> Definition.public()
    |> Map.merge(%{members: Server.member_rows(queue.members), waiting: [], active: []})
  end

  defp push_to_subs(state, domain, event) do
    for {pid, %{domains: domains}} <- state.subs, MapSet.member?(domains, domain) do
      send(pid, {:kelix_queues, domain, event})
    end

    :ok
  end

  # ── persistence ──────────────────────────────────────────────────────────────

  # The path to write to, or nil when there is nothing to write: no file, or one
  # that could not be read — overwriting an unreadable file with an empty set is
  # how an operator loses every queue to a stray byte.
  defp restore(nil) do
    Logger.warning(
      module: __MODULE__,
      message: "no queue_file: queues live in memory only, a restart forgets them"
    )

    {nil, %{}}
  end

  defp restore(path) do
    case Store.load(path) do
      {:ok, queues} ->
        Logger.info(
          module: __MODULE__,
          message: "#{length(queues)} queue(s) restored from #{path}"
        )

        {path, Enum.reduce(queues, %{}, &restore_queue/2)}

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message:
            "#{path} could not be read (#{inspect(reason)}): its queues are NOT restored " <>
              "and the file is left untouched — fix it and restart"
        )

        {nil, %{}}
    end
  end

  # A hand-edited file can declare a queue twice; the second is refused rather
  # than allowed to shadow the first.
  defp restore_queue(queue, acc) do
    if Map.has_key?(acc, key(queue)) do
      Logger.error(
        module: __MODULE__,
        message: "queue #{name(queue)} appears twice; second ignored"
      )

      acc
    else
      Map.put(acc, key(queue), queue)
    end
  end

  # Never fatal: a queue that is defined is worth more than a file that is up to
  # date, so a failed write is logged and the command still succeeds.
  defp persist(%{file: nil} = state), do: state

  defp persist(%{file: path} = state) do
    case Store.save(path, list(state, nil)) do
      :ok ->
        state

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message:
            "could not write the queues to #{path} (#{inspect(reason)}): " <>
              "they are live, but a restart will not bring them back"
        )

        state
    end
  end
end
