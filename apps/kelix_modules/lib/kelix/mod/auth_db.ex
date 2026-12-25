defmodule Kelix.Mod.AuthDb do
  @moduledoc """
  Digest authentication backed by a `subscriber` table (design §7.4, §12.3), in
  MariaDB/MySQL or in PostgreSQL — `driver` in `[module.auth_db]` picks which
  (default `mysql`; see `Kelix.Mod.AuthDb.Pool`). It **decides**, it never
  composes a SIP response (§11.1): the verdict is what the script maps onto a
  401, a 407 or a 403.

  The secret is stored as **HA1** (`H(user:realm:password)`); the hash `H` is
  `password_hash = "md5" | "sha256"` (default `md5`). The realm is the domain's
  nominal name.

  Facades:

    * `authenticate/3`         — verdict for **any** request, with the identity it
      proved; the general form;
    * `do_registration_auth/3` — compatibility wrapper for older REGISTER scripts,
      answering the bare `:ok` they match on; new scripts use `authenticate/3` and
      keep the authorized `:registration_aor`;
    * `challengeable?/1`       — is this request one to authenticate at all;
    * `fetch_credential/3`     — the secret, and the one function a different backend
      would rewrite (see docs/design/kelixip_roadmap.md);
    * `lookup_ha1/2`, `challenge_algorithm/0`.

  The DB connection is the module's supervised service (`child_spec/2`); the
  verdict logic is pure apart from the credential lookup, which is injectable for
  tests (`:ha1_lookup`).

  The link itself — a permanent pool, opened over **TLS first** and only falling
  back to cleartext when `allow_insecure_db_connection` says so — belongs to
  `Kelix.Mod.AuthDb.Pool`, which is also what `kelictl auth_db show` reports.

  ## The registered accounts (kelescope's `/users` panel)

  On top of the verdict, the module reads and writes the `subscriber` table
  itself — the SQL lives in `Kelix.Mod.AuthDb.Users`:

    * `subscribe_subscribers/2` / `unsubscribe_subscribers/2` — the live view,
      through `Kelix.Control.subscribe_subscribers/2`: a snapshot of the domain's
      accounts (`%{username, domain, ha1_set}` — **never the HA1**), then
      `{:kelix_subscribers, domain, {:upsert, row}}` /
      `{:kelix_subscribers, domain, {:remove, aor}}` at each change;
    * the `user list|show|create|update|delete` control commands
      (`describe_control/0`), the write ones hashing the cleartext password into
      HA1 before it reaches the base — the password is never stored in clear,
      never returned, never logged.

  The module is therefore a GenServer service (`Kelix.Mod.AuthDb`) supervising the
  pool (`:rest_for_one`: a pool that restarts takes the subscriptions with it),
  exactly like `queue`. The verdict facades never go through the service — a
  REGISTER is never queued behind a kelictl command.
  """
  use GenServer
  @behaviour Kelix.Module
  require Logger

  alias Kelix.Mod.AuthDb.Pool
  alias Kelix.Mod.AuthDb.Users

  @doc """
  Take this module's verbs into a scenario: the alias, and the service building
  blocks it publishes (`Kelix.Mod.AuthDb.SBB`).

      use Kelix.Mod.AuthDb

      state authenticate_caller do
        AuthDb.SBB.authenticate()
        ...
      end

  The alias is on the **module**, not on `SBB`: two modules publishing blocks
  would both want the bare `SBB`, and the second `use` would win — a script using
  `registrar` and `auth_db` together is the ordinary case, not a corner one. The
  prefix a reader wants is which module provides the verb anyway.

  This does not replace `config(uses_modules: [:auth_db])`, which checks a
  different thing: the `use` says the **code** is installed (it does not compile
  otherwise), the declaration says a **configured instance** exists. A `.beam` in
  `module_dir` with no `[module.auth_db]` block passes the first and fails the
  second, which is exactly the case the preflight is there to catch.
  """
  defmacro __using__(_opts) do
    # Teach the scenario that `:auth` is a block namespace, so `on_events`
    # classifies the block's returns as scenario events even in a state written
    # before the call site — see docs/design/DESIGN-SBB.md#21-the-shape-of-a-return.
    SIP.Scenario.register_namespace(__CALLER__.module, :auth)

    quote do
      alias Kelix.Mod.AuthDb
      require Kelix.Mod.AuthDb.SBB
    end
  end

  @typedoc """
  The secret an authentication needs, as the backend holds it.

  A tagged tuple rather than a bare HA1 string, because the shape is what will
  differ the day a second backend lands: a Diameter Cx `MAA` answers with the H(A1)
  under `Digest-MD5` (this shape) but with a RAND/AUTN/XRES vector under AKA (a
  different one). Naming the shape now is what keeps `fetch_credential/2` a
  contract rather than a MariaDB detail.
  """
  @type credential :: {:ha1, algorithm :: String.t(), hex :: String.t()}

  @typedoc "Who the digest proved the sender to be. `user` is the subscriber key, not the claim."
  @type identity :: %{
          optional(:registration_aor) => %SIP.Uri{} | nil,
          user: String.t(),
          realm: String.t()
        }

  @type verdict :: :ok | {:requireauth, boolean} | {:reject, integer, String.t()}
  @type auth_verdict ::
          {:ok, identity} | {:requireauth, boolean} | {:reject, integer, String.t()}

  # `password_hash` → the algorithm, as advertised in the challenge and computed by
  # SIP.Auth. The stored HA1 was salted with exactly one hash, so THAT is the
  # algorithm — not whatever the client puts in its Authorization header.
  #
  # Anything outside this table must be refused *before* reaching
  # `SIP.Auth.algo2atom/1`, which raises — and an exception in a facade kills the
  # scenario instance, leaving the REGISTER unanswered (§8.2).
  @hash_algorithms %{"md5" => "MD5", "sha256" => "SHA-256"}

  # Every key a [module.auth_db] block may carry. `module` is the generic
  # module-resolution key handled by Kelix.ModuleSupervisor.
  @config_keys ~w(module table ha1_column user_column domain_column password_hash
                  identity_check) ++ Kelix.DB.Pool.link_keys()

  # What to do when the digest proves one identity and the request claims another
  # (see check_identity/3). REGISTER defaults to `strict`: allowing Alice's digest
  # to bind Bob's AOR would let any subscriber take over another subscriber's
  # registration. Other methods keep `warn` for trunk compatibility. An explicit
  # `identity_check` configuration overrides both defaults and is the opt-in
  # exception path for a trunk that has reviewed the risk.
  @identity_checks ~w(strict warn off)
  @default_identity_check "warn"
  @default_registration_identity_check "strict"

  # ── Kelix.Module behaviour ───────────────────────────────────────────────────

  @doc """
  Supervised child spec: the connection pool to the subscriber DB, opened by
  `Kelix.Mod.AuthDb.Pool` (which negotiates the transport — TLS first), then the
  module's own service (`Kelix.Mod.AuthDb`, registered) holding the live-view
  subscriptions and running the `user …` control commands. `:rest_for_one`: the
  service reads the pool, and one that outlived it would answer for a base it
  can no longer reach — a pool restart drops the subscriptions with it, which is
  what kelescope re-subscribes to on `:DOWN` of the owner.

  `child_spec/2` also stashes the facade config (table/columns/hash) into app env,
  so the stateless facades resolve it without the pid.

  The block is read over the `[database]` defaults (`Kelix.DB.Pool.with_defaults/1`),
  here and in `validate_config/1` alike.
  """
  @impl Kelix.Module
  def child_spec(_name, config) do
    config = Kelix.DB.Pool.with_defaults(config)
    configure(config)

    %{
      id: __MODULE__,
      type: :supervisor,
      start:
        {Supervisor, :start_link,
         [
           [
             %{id: Pool.conn(), start: {Pool, :start_link, [config]}},
             %{id: :service, start: {__MODULE__, :start_link, [config]}}
           ],
           [strategy: :rest_for_one]
         ]}
    }
  end

  @impl Kelix.Module
  def validate_config(config) when is_map(config) do
    config = Kelix.DB.Pool.with_defaults(config)

    with :ok <- reject_unknown_keys(config),
         :ok <- Kelix.DB.Pool.validate(config, "subscriber"),
         :ok <- hash_ok(config),
         :ok <- identity_check_ok(config) do
      identifiers_ok(config)
    end
  end

  def validate_config(_), do: {:error, "block must be a table"}

  @impl Kelix.Module
  def describe(),
    do: %{
      version: "1.4",
      exports: [
        authenticate: 3,
        challengeable?: 1,
        challenge_algorithm: 0,
        do_registration_auth: 3,
        fetch_credential: 2,
        lookup_ha1: 2,
        subscriber?: 2,
        subscribe_subscribers: 2,
        unsubscribe_subscribers: 2,
        subscriber_aors: 1
      ]
    }

  # ── control surface (§8.1, §10) ──────────────────────────────────────────────

  @user_path "/users/:aor"

  @admin_arg %{name: "admin", required: false, help: "operator identity, traced in this node's logs"}

  @aor_arg %{
    name: "aor",
    required: true,
    help: "user@domain",
    values: {:subscriber_aors, ["domain"]}
  }

  # The cleartext password, and the warning that belongs with it on a command
  # line: `kelictl` puts its arguments in the shell history.
  @password_help_create "cleartext password — hashed to HA1 by the node before the INSERT, never stored in clear, returned or logged. On a command line it lands in the shell history: prefer the REST API"
  @password_help_update "new cleartext password — hashed to HA1 by the node, never stored in clear, returned or logged; empty keeps the current one. On a command line it lands in the shell history"

  @impl Kelix.Module
  def describe_control() do
    [
      %{
        name: "show",
        rest: {:get, "/db"},
        rw: :r,
        args: [],
        render: %{
          kind: :detail,
          fields: ~w(state host port database username table driver tls certificate transport
                     pool_size query_timeout_ms error)
        },
        help: "The subscriber-DB link: does it answer, where does it point, is it encrypted"
      },
      %{
        name: "user list",
        rest: {:get, "/users"},
        rw: :r,
        args: [
          %{name: "domain", required: false, help: "only this domain (name or alias)"},
          @admin_arg
        ],
        render: %{kind: :table, columns: ~w(username domain ha1_set)},
        errors: %{unknown_domain: 400, down: 503},
        help:
          "List the registered accounts — user@domain and whether a password is set, never the HA1"
      },
      %{
        name: "user show",
        rest: {:get, @user_path},
        rw: :r,
        args: [@aor_arg, @admin_arg],
        render: %{kind: :detail, fields: ~w(username domain ha1_set)},
        errors: %{not_found: 404, down: 503},
        help: "Show one account — never the HA1"
      },
      %{
        name: "user create",
        rest: {:post, "/users"},
        status: 201,
        rw: :w,
        args: [
          %{
            name: "aor",
            required: false,
            help: "user@domain — or give username and domain separately"
          },
          %{name: "password", required: true, help: @password_help_create},
          %{name: "username", required: false, help: "user part, with domain — alternative to aor"},
          %{name: "domain", required: false, help: "domain, with username — alternative to aor"},
          @admin_arg
        ],
        errors: %{exists: 409, unknown_domain: 400, invalid: 400, down: 503},
        help: "Create an account in the subscriber table (realm = the domain's canonical name)"
      },
      %{
        name: "user update",
        rest: {[:put, :patch], @user_path},
        rw: :w,
        args: [
          @aor_arg,
          %{name: "new_aor", required: false, help: "user@domain to move the account to (same domain: rename)"},
          %{name: "password", required: false, help: @password_help_update},
          @admin_arg
        ],
        errors: %{not_found: 404, exists: 409, unknown_domain: 400, invalid: 400, down: 503},
        help: "Change an account's AOR and/or its password — at least one of new_aor, password"
      },
      %{
        name: "user delete",
        rest: {:delete, @user_path},
        rw: :w,
        args: [@aor_arg, @admin_arg],
        errors: %{not_found: 404, down: 503},
        help: "Delete an account from the subscriber table"
      }
    ]
  end

  @doc """
  Run a declared control command.

  `show` never fails on a base that is down — "down, and here is why" is its
  answer, not its error. What it does refuse is an argument: it takes none, and
  silently ignoring one would let `kelictl auth_db show verbose` read as a
  different view. It also stays off the service on purpose: `show` is the
  command an operator runs when things are stuck, so it answers as long as the
  pool does.

  The `user …` commands run in the module's service (`Kelix.Module.safe_call/3`):
  they read and write the subscriber table and push the change to the
  subscribers of the domain. `{:error, :down}` / `:timeout` when the service is
  not running or does not answer.
  """
  @impl Kelix.Module
  def handle_control("show", args) when is_map(args) do
    case extra_args(args) do
      [] -> {:ok, Pool.describe()}
      extra -> {:error, "show takes no argument, got: #{Enum.join(extra, ", ")}"}
    end
  end

  def handle_control("user " <> _rest = command, args) when is_map(args) do
    Kelix.Module.safe_call(
      __MODULE__,
      {:control, command, Map.delete(args, "args")},
      timeout: control_timeout()
    )
  end

  def handle_control(command, _args), do: {:error, {:unknown_command, command}}

  # A command is one probe plus at most two queries (find, then the write), each
  # bounded by call_timeout_ms — the facade call gets room for all of them.
  defp control_timeout do
    4 * Map.get(cfg(), :call_timeout_ms, Kelix.Module.default_call_timeout_ms())
  end

  # `kelictl` hands the leftover tokens under "args"; REST merges the path, query
  # and body keys at the top level. A command with no argument reduces both shapes
  # to the same question: is there anything here we did not ask for?
  defp extra_args(args) do
    tokens = args |> Map.get("args", []) |> List.wrap() |> Enum.map(&to_string/1)
    tokens ++ (Map.keys(args) -- ["args"])
  end

  # ── the live view of the accounts (kelescope's /users panel) ────────────────

  @doc """
  Subscribe `pid` to the registered accounts (the `subscriber` table) of
  `domain` as they change — kelescope's live /users view, reached through
  `Kelix.Control.subscribe_subscribers/2`. `domain` is folded to the canonical
  name (name or alias, any case), which is also the realm of the accounts.

  Answers `{:ok, %{domain: canonical, owner: pid() | nil, subscribers: rows}}`,
  one `%{username, domain, ha1_set}` row per account — **never the HA1 nor any
  secret** — and `pid` then receives `{:kelix_subscribers, domain, {:upsert,
  row}}` and `{:kelix_subscribers, domain, {:remove, aor}}` (`aor` is
  `user@domain`) at each change, no polling needed. The snapshot and the
  registration happen in one message of the service, so no change falls between
  them.

  `owner: nil` with an empty list means there is no link to the base at the
  moment of the subscription; `{:error, :down}` when the base did not answer the
  SELECT. Plus the facade errors `:down` / `:timeout` when the service is not
  running. Subscribers are monitored: a dead `pid` is dropped on its `:DOWN`.
  """
  @spec subscribe_subscribers(pid(), String.t()) ::
          {:ok, %{domain: String.t(), owner: pid() | nil, subscribers: [map]}}
          | {:error, :down | :timeout}
  def subscribe_subscribers(pid, domain) when is_pid(pid) and is_binary(domain) do
    domain = Kelix.Domains.nominal(domain)

    Kelix.Module.safe_call(
      __MODULE__,
      {:subscribe_subscribers, domain, pid},
      timeout: 2 * Map.get(cfg(), :call_timeout_ms, Kelix.Module.default_call_timeout_ms())
    )
  end

  @doc "Stop a subscription started by `subscribe_subscribers/2`."
  @spec unsubscribe_subscribers(pid(), String.t()) :: :ok | {:error, :down | :timeout}
  def unsubscribe_subscribers(pid, domain) when is_pid(pid) and is_binary(domain) do
    domain = Kelix.Domains.nominal(domain)
    _ = Kelix.Module.safe_call(__MODULE__, {:unsubscribe_subscribers, domain, pid})
    :ok
  end

  @doc """
  Every account as a `user@domain` token, sorted — the vocabulary the `aor`
  argument of the `user show|update|delete` commands completes to
  (`values: {:subscriber_aors, ["domain"]}` in `describe_control/0`). Never
  the HA1. `[]` when the base does not answer.
  """
  @spec subscriber_aors(String.t() | nil) :: [String.t()]
  def subscriber_aors(domain \\ nil) do
    case Users.list(domain && Kelix.Domains.nominal(domain)) do
      {:ok, rows} -> rows |> Enum.map(&Users.aor_of(&1.username, &1.domain)) |> Enum.sort()
      {:error, _} -> []
    end
  end

  defp hash_ok(config) do
    case Map.get(config, "password_hash") do
      nil -> :ok
      h when is_map_key(@hash_algorithms, h) -> :ok
      _ -> {:error, "password_hash must be one of #{Enum.join(Map.keys(@hash_algorithms), "|")}"}
    end
  end

  defp identity_check_ok(config) do
    case Map.get(config, "identity_check") do
      nil -> :ok
      v when v in @identity_checks -> :ok
      _ -> {:error, "identity_check must be one of #{Enum.join(@identity_checks, "|")}"}
    end
  end

  # Fail fast on a typo. Without this, `ha1_colum = "ha1b"` is silently ignored,
  # the lookup falls back to the default column and every REGISTER gets a 403 that
  # nothing in the logs explains.
  defp reject_unknown_keys(config) do
    case Map.keys(config) -- @config_keys do
      [] -> :ok
      extra -> {:error, "unknown key(s): #{Enum.join(Enum.sort(extra), ", ")}"}
    end
  end

  # Table/column names are interpolated into the SQL (they cannot be bound as
  # parameters). The config file is root-owned, so this is defence in depth rather
  # than an injection fix — but it costs nothing and turns a corrupted config into
  # a boot error instead of a syntax error on every query.
  @identifier ~r/\A[A-Za-z0-9_]+\z/
  @identifier_keys ~w(table ha1_column user_column domain_column)

  defp identifiers_ok(config) do
    Enum.reduce_while(@identifier_keys, :ok, fn key, :ok ->
      case Map.get(config, key) do
        nil ->
          {:cont, :ok}

        v when is_binary(v) ->
          if Regex.match?(@identifier, v),
            do: {:cont, :ok},
            else: {:halt, {:error, "#{key} must be a plain SQL identifier, got #{inspect(v)}"}}

        _ ->
          {:halt, {:error, "#{key} must be a string"}}
      end
    end)
  end

  # config the facades need (table / columns / hash / timeout), kept in app env
  # under the module name so lookup_ha1/do_registration_auth read it without the pid.
  defp auth_cfg(config) do
    %{
      table: config["table"] || "subscriber",
      ha1_column: config["ha1_column"] || "ha1",
      user_column: config["user_column"] || "username",
      domain_column: config["domain_column"] || "domain",
      password_hash: config["password_hash"] || "md5",
      # Keep an unset policy unset: the default depends on the request method
      # (`strict` for REGISTER, `warn` otherwise), decided in check_identity/3.
      identity_check: config["identity_check"],
      driver: Pool.driver(config),
      call_timeout_ms: config["call_timeout_ms"] || Kelix.Module.default_call_timeout_ms()
    }
  end

  @doc "Store the facade config in app env (also done by `child_spec/2`)."
  def configure(config), do: Application.put_env(:kelixip, __MODULE__, auth_cfg(config))

  @default_cfg %{
    ha1_column: "ha1",
    table: "subscriber",
    user_column: "username",
    domain_column: "domain",
    password_hash: "md5",
    identity_check: nil,
    driver: :mysql
  }

  # Anything but a map (unset, or explicitly set to nil) means "not configured".
  # Public (`@doc false`) so the submodule `Kelix.Mod.AuthDb.Users` reads the same
  # config as the facades.
  @doc false
  def cfg() do
    case Application.get_env(:kelixip, __MODULE__) do
      %{} = cfg -> cfg
      _ -> Map.put(@default_cfg, :call_timeout_ms, Kelix.Module.default_call_timeout_ms())
    end
  end

  @doc """
  The digest algorithm this backend accepts, in the spelling to advertise in the
  `WWW-Authenticate` challenge (`MD5` / `SHA-256`).

  It follows `password_hash`, because the stored HA1 was salted with that hash
  and no other: the script asks for it so the challenge names the algorithm the
  base can actually verify (§11.1 — the module decides, the script composes).
  """
  @spec challenge_algorithm() :: String.t()
  def challenge_algorithm() do
    hash_algorithm(cfg())
  end

  defp hash_algorithm(cfg) do
    Map.get(@hash_algorithms, Map.get(cfg, :password_hash) || "md5") ||
      Map.fetch!(@hash_algorithms, "md5")
  end

  # ── facades ──────────────────────────────────────────────────────────────────

  @doc "HA1 for `username`@`realm` from the subscriber table. `{:ok, ha1}` / `:notfound` / `{:error, r}`."
  @spec lookup_ha1(String.t(), String.t()) :: {:ok, String.t()} | :notfound | {:error, term}
  def lookup_ha1(username, realm) do
    c = cfg()
    conn = Pool.conn()

    # non-blocking guarantee (§8.2): a down pool yields {:error, :down}, a slow
    # query is bounded by call_timeout_ms — the facade never hangs the instance.
    if Process.whereis(conn) == nil do
      {:error, :down}
    else
      driver = Map.get(c, :driver, :mysql)

      sql =
        "SELECT #{c.ha1_column} FROM #{c.table} WHERE #{c.user_column} = #{placeholder(driver, 1)} " <>
          "AND #{c.domain_column} = #{placeholder(driver, 2)} LIMIT 1"

      timeout = Map.get(c, :call_timeout_ms, Kelix.Module.default_call_timeout_ms())

      case Pool.driver_module(driver).query(conn, sql, [username, realm], timeout: timeout) do
        {:ok, %{rows: [[ha1]]}} -> {:ok, ha1}
        {:ok, %{rows: []}} -> :notfound
        {:error, reason} -> {:error, reason}
      end
    end
  rescue
    e -> {:error, e}
  end

  # MySQL binds positionally with `?`; PostgreSQL wants the parameter's own
  # number (`$1`, `$2`, …) — a table/column name is interpolated either way
  # (identifiers_ok/1 already refused anything that is not a plain identifier).
  defp placeholder(:postgres, index), do: "$#{index}"
  defp placeholder(_mysql, _index), do: "?"

  @doc """
  The secret for `username`@`realm`, in the shape the authentication needs.

  The **abstraction point of the backend**: everything above it — nonce, digest,
  identity — is method- and storage-agnostic, and a second backend (LDAP, an HTTP
  endpoint, Diameter Cx under `Digest-MD5`) is this one function rewritten. What is
  *not* here is deliberate: the algorithm is the backend's, not the client's, since
  the stored secret was salted with one hash and no other.

  `{:ok, credential}` / `:notfound` / `{:error, reason}`.
  """
  @spec fetch_credential(String.t() | nil, String.t(), keyword) ::
          {:ok, credential} | :notfound | {:error, term}
  def fetch_credential(username, realm, opts \\ []) do
    algorithm = hash_algorithm(cfg())

    case lookup(username, realm, opts) do
      {:ok, ha1} -> {:ok, {:ha1, algorithm, normalize_hex(ha1)}}
      other -> other
    end
  end

  @doc """
  Is `username`@`realm` a subscriber of this deployment?

  The existence question alone, without the secret that answers it: a script
  refusing a SUBSCRIBE for a presentity nobody provisioned (**404**) has no use
  for an HA1, and moving one through a scenario to compare it against `:notfound`
  is a credential travelling for nothing.

  `true` / `false`, and `false` on a base that cannot answer — with the reason
  logged. A caller that must tell "no such user" from "the base is down" asks
  `fetch_credential/3`, which keeps the three-way answer.
  """
  @spec subscriber?(String.t() | nil, String.t()) :: boolean
  def subscriber?(username, realm) do
    case lookup(username, realm, []) do
      {:ok, _ha1} ->
        true

      :notfound ->
        false

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "subscriber? #{inspect(username)}@#{realm} unanswered: #{inspect(reason)}"
        )

        false
    end
  end

  # ACK has no response to carry a challenge (RFC 3261 §17.1.1.3); CANCEL must be
  # accepted for the transaction it cancels (§22.1). OPTIONS is challengeable: the
  # liveness ping is protected by the routing — it reaches the keepalive rule or
  # the core (Kelix.Options), never a script that authenticates.
  @never_challenged [:ACK, :CANCEL]

  @doc """
  Should this request be authenticated at all?

  The rule is **"an initial request, other than ACK and CANCEL"** — not
  "creates a dialog", which would need a per-method list to maintain and would miss
  MESSAGE / PUBLISH. An in-dialog request is excluded because the dialog was
  authenticated when it was created: re-challenging mid-call breaks UAs and proves
  nothing new.
  """
  @spec challengeable?(map) :: boolean
  def challengeable?(req) when is_map(req) do
    Map.get(req, :method) not in @never_challenged and not SIP.Msg.Ops.in_dialog?(req)
  end

  @doc """
  Authentication verdict for **any** request against `realm`. Never builds a SIP
  message (§11.1) — the script composes the 401 or the 407 from the verdict.

    * `{:ok, identity}` — the digest checks out; `identity.user` is the subscriber
      it proved, which a script can bill or log;
    * `{:requireauth, stale?}` — challenge (`stale = true` ⇒ old or replayed nonce,
      so the client replays transparently);
    * `{:reject, code, reason}` — 403 (bad password / unknown user / wrong realm),
      500 (the backend could not answer).

  `realm` is the realm to **require**, and it is the caller's decision because the
  two differ by method: a REGISTER authenticates the holder of the AOR in `To`, an
  INVITE authenticates the *caller*, whose realm is the domain of its `From` — which
  is not necessarily the domain that routed the request. A script serving one domain
  passes `sip_ctx.domain` and is right in both cases.

  `opts`:

    * `:identity_check` — `:strict | :warn | :off`, overriding `[module.auth_db]
      identity_check`. The default is `strict` for REGISTER and `warn` for other
      methods; an explicit configuration overrides both defaults. See below.
    * `:identity` — which claim to compare against: `:auto` (default — `To` for a
      REGISTER, `From` otherwise), `:to`, `:from`, or `:none`.
    * `:ha1_lookup` — `fn user, realm -> {:ok, ha1} | :notfound | {:error, r}`, for
      tests; `:now` / `:max_age` / `:secret` are forwarded to `SIP.Auth.Nonce`.

  **On the identity check.** A valid digest proves who holds the password — it does
  **not** prove the `From` is theirs. Without this check Alice authenticates with her
  own credentials and places a call as `From: Bob`: identity spoofing, and in a
  metered deployment, fraud. It is the rule SIP servers most often omit, which is
  why it is here rather than left to each script.
  """
  @spec authenticate(map, String.t(), keyword) :: auth_verdict
  def authenticate(req, realm, opts \\ []) do
    case auth_header(req) do
      nil ->
        {:requireauth, false}

      auth when is_map(auth) ->
        if auth["realm"] == realm do
          verify(req, realm, auth, opts)
        else
          # Not "the password is wrong" but "this credential was minted for someone
          # else's server" — a probe, or a misprovisioned phone. Logged as such: the
          # two have opposite fixes and the same 403 on the wire.
          reject(
            req,
            :bad_realm,
            "credential minted for realm #{inspect(auth["realm"])}, not #{realm}",
            auth["username"],
            realm
          )
        end
    end
  rescue
    # A verdict is the contract (§8.2): whatever goes wrong below — a malformed
    # auth param, a driver blowing up — this must not raise. An exception here
    # would kill the scenario instance and the request would go UNANSWERED,
    # which is strictly worse for the client than any error response.
    e ->
      Logger.error(module: __MODULE__, message: "auth crashed: #{Exception.message(e)}")

      {:reject, 500, "Server Internal Error"}
  end

  @doc """
  Compatibility wrapper for a REGISTER — `authenticate/3` with the identity pinned
  to `To`, answering the bare `:ok` older registrar scripts match on.

  New registrar scripts should call `authenticate/3` with `identity: :to` instead:
  the successful identity then carries `:registration_aor`, which can be passed to
  `Kelix.Mod.Registrar.save_authorized/3`. REGISTER defaults to `identity_check:
  :strict`; an explicit module or per-call policy remains the trunk exception path.
  """
  @spec do_registration_auth(map, String.t(), keyword) :: verdict
  def do_registration_auth(req, domain, opts \\ []) do
    case authenticate(req, domain, Keyword.put(opts, :identity, :to)) do
      {:ok, _identity} -> :ok
      other -> other
    end
  end

  defp verify(req, domain, auth, opts) do
    expected_algorithm = hash_algorithm(cfg())

    if SIP.Auth.canonical_algorithm(algorithm(auth)) == expected_algorithm do
      case SIP.Auth.Nonce.validate(auth["nonce"] || "", domain, nonce_opts(opts)) do
        :invalid -> {:requireauth, false}
        :stale -> {:requireauth, true}
        :ok -> check_credentials(req, domain, auth, expected_algorithm, opts)
      end
    else
      # The stored HA1 only verifies under `password_hash`; trying to honour the
      # client's choice would either fail obscurely or reach the raising
      # algo2atom/1. Re-challenge instead — our challenge names the algorithm we
      # want, so a sane client comes back with it. Never a raise, never silence.
      Logger.info(
        module: __MODULE__,
        message:
          "digest algorithm #{inspect(algorithm(auth))} does not match the stored " <>
            "#{expected_algorithm} hash; re-challenging"
      )

      {:requireauth, false}
    end
  end

  defp check_credentials(req, domain, auth, _algorithm, opts) do
    user = subscriber_of(auth["username"])

    with :ok <- check_nc(auth),
         # The algorithm comes back WITH the credential: it is a property of the
         # stored secret, not of the request. `verify/4` has already refused a
         # client asking for another one.
         {:ok, {:ha1, algorithm, ha1}} <- fetch_credential(user, domain, opts),
         expected =
           SIP.Auth.expected_response_from_ha1(algorithm, ha1, req_method(req), auth),
         true <- secure_equal?(normalize_hex(expected), normalize_hex(auth["response"])) do
      check_identity(req, %{user: user, realm: domain}, opts)
    else
      :replay ->
        {:requireauth, true}

      # Told apart in the log and NOT on the wire: both answer 403, so nothing
      # leaks whether the account exists, while an operator (and, later, a
      # fail2ban jail) can treat 5 wrong passwords and 5 unknown users very
      # differently — nobody mistypes a username five times.
      :notfound ->
        reject(req, :unknown_user, "no subscriber #{inspect(user)}@#{domain}", user, domain)

      false ->
        reject(req, :bad_password, "digest mismatch for #{inspect(user)}@#{domain}", user, domain)

      {:error, reason} ->
        Logger.error(module: __MODULE__, message: "credential lookup failed: #{inspect(reason)}")
        {:reject, 500, "Server Internal Error"}
    end
  end

  # The digest proved `identity.user`. Does the request claim to be someone else?
  defp check_identity(req, identity, opts) do
    mode = Keyword.get(opts, :identity_check, configured_identity_check(req))
    claimed = claimed_identity(req, opts)

    case {mode, claimed} do
      {mode, _claimed} when mode not in [:strict, :warn, :off] ->
        Logger.warning(
          module: __MODULE__,
          message: "#{req_method(req)} refused: invalid identity_check #{inspect(mode)}"
        )

        {:reject, 403, "Forbidden"}

      {:off, _} ->
        allow_identity(req, identity, claimed)

      # Nothing to compare with (no From/To user part): not a mismatch. REGISTER
      # still carries a nil registration_aor, which save_authorized/3 refuses for
      # a request that does have an AOR.
      {_mode, nil} ->
        allow_identity(req, identity, claimed)

      {mode, claimed} ->
        if identity_matches?(req, claimed, identity) do
          allow_identity(req, identity, claimed)
        else
          Logger.warning(
            module: __MODULE__,
            message:
              "#{req_method(req)} authenticated as #{inspect(identity.user)} but asserts " <>
                "#{inspect(claimed_label(claimed))} (identity_check: #{mode})"
          )

          if mode == :strict do
            # HIGH-01: a valid digest asserting another user's AOR is the
            # account-takeover attack itself, and this is the only place it is
            # refused — reject/4 never sees it. Same line shape as reject/4, so
            # one fail2ban filter reads both.
            {proto, ip, port} = SIP.Msg.Ops.source_flow(req) || {nil, nil, nil}

            Elixip.Security.report(%Elixip.Security.Incident{
              type: :auth_failure,
              src: ip,
              port: port,
              proto: proto,
              method: req_method(req),
              realm: identity.realm,
              user: identity.user,
              reason: :identity_mismatch
            })

            {:reject, 403, "Forbidden"}
          else
            allow_identity(req, identity, claimed)
          end
        end
    end
  end

  # A successful REGISTER verdict carries the AOR the policy authorized. Under the
  # default strict policy it is the verified identity; under an explicit warn/off
  # trunk exception it is the requested AOR whose mismatch was knowingly allowed.
  defp allow_identity(req, identity, claimed) do
    SIP.Transport.ImplHelpers.mark_authenticated(req)

    if req_method(req) == :REGISTER do
      {:ok, Map.put(identity, :registration_aor, claimed)}
    else
      {:ok, identity}
    end
  end

  defp identity_matches?(
         req,
         %SIP.Uri{userpart: claimed_user, domain: claimed_domain},
         %{user: user, realm: realm}
       )
       when is_binary(claimed_user) and is_binary(user) do
    String.downcase(claimed_user) == String.downcase(user) and
      (req_method(req) != :REGISTER or same_domain?(claimed_domain, realm))
  end

  defp identity_matches?(_req, claimed, %{user: user})
       when is_binary(claimed) and is_binary(user),
       do: String.downcase(claimed) == String.downcase(user)

  defp identity_matches?(_req, _claimed, _identity), do: false

  defp same_domain?(left, right),
    do: normalize_domain(left) == normalize_domain(right)

  defp normalize_domain(nil), do: nil

  defp normalize_domain(domain),
    do: domain |> Kelix.Domains.nominal() |> String.downcase()

  defp claimed_label(%SIP.Uri{userpart: user, domain: domain}), do: "#{user}@#{domain}"
  defp claimed_label(claimed), do: claimed

  # Which claim to hold the authenticated user against. A REGISTER binds the full
  # AOR in To (user and domain); everything else keeps the historical username-only
  # From comparison so existing trunk policies do not change. Read through
  # SIP.Msg.Ops, the stack's single reading of raw and struct headers.
  defp claimed_identity(req, opts) do
    case Keyword.get(opts, :identity, :auto) do
      :none -> nil
      :to -> claim_for(req, :to)
      :from -> claim_for(req, :from)
      :auto -> claimed_identity(req, identity: default_claim(req))
    end
  end

  defp claim_for(req, header) do
    if req_method(req) == :REGISTER do
      SIP.Msg.Ops.header_uri(req, header)
    else
      case header do
        :to -> SIP.Msg.Ops.to_username(req)
        :from -> SIP.Msg.Ops.from_username(req)
      end
    end
  end

  defp default_claim(req), do: if(req_method(req) == :REGISTER, do: :to, else: :from)

  defp configured_identity_check(req) do
    policy = Map.get(cfg(), :identity_check)
    # Only nil means unset. In particular, false must not fall back through ||.
    policy = if is_nil(policy), do: default_identity_check(req), else: policy

    case policy do
      "strict" -> :strict
      "warn" -> :warn
      "off" -> :off
      # Invalid out-of-band configuration reaches check_identity/3 unchanged and
      # is refused there. Normal validation rejects it before boot; this is defence
      # in depth, not a fallback to strict/warn that could accept a matching claim.
      invalid -> invalid
    end
  end

  defp default_identity_check(req) do
    if req_method(req) == :REGISTER,
      do: @default_registration_identity_check,
      else: @default_identity_check
  end

  # One 403 on the wire, one named cause in the log, one security incident. The
  # cause is what tells a misprovisioned phone from a scanner, and it exists
  # nowhere else: until now a refused REGISTER produced no log line at all. The
  # incident is the same cause with the source the request came from, which is
  # what a fail2ban jail reads (docs/design/fail2ban-plan.md).
  defp reject(req, cause, detail, user, realm) do
    Logger.warning(
      module: __MODULE__,
      message: "#{req_method(req)} refused (#{cause}): #{detail}"
    )

    {proto, ip, port} = SIP.Msg.Ops.source_flow(req) || {nil, nil, nil}

    Elixip.Security.report(%Elixip.Security.Incident{
      type: :auth_failure,
      src: ip,
      port: port,
      proto: proto,
      method: req_method(req),
      realm: realm,
      user: if(is_binary(user), do: user),
      reason: cause
    })

    {:reject, 403, "Forbidden"}
  end

  # ── internals ────────────────────────────────────────────────────────────────

  defp auth_header(req), do: Map.get(req, :authorization) || Map.get(req, :proxyauthorization)

  defp algorithm(auth) do
    case auth["algorithm"] do
      a when is_binary(a) and a != "" -> String.upcase(a)
      _ -> "MD5"
    end
  end

  @doc """
  The subscriber-table key for a digest username.

  Two credential conventions coexist in the wild, and the difference is *only* in
  how HA1 was salted — the table row is keyed on the bare user in both:

    * `ha1`  = `H(user:realm:password)`          — the client authenticates as `user`
    * `ha1b` = `H(user@domain:realm:password)`   — the client authenticates as `user@domain`

  So the `@domain` part, when present, is stripped for the **row lookup** while the
  HA1 compared stays whatever `ha1_column` holds — which is what makes an `ha1b`
  deployment work at all. Not stripping it meant an `ha1b` base could never
  authenticate anyone: the only username form it is valid for is the one the
  lookup could not resolve.

  The domain part is deliberately not checked against the realm: it may legally be
  an alias of the served domain. A mismatch simply fails the HA1 comparison, since
  the client hashed a different A1.
  """
  @spec subscriber_of(String.t() | nil) :: String.t() | nil
  def subscriber_of(username) when is_binary(username) do
    case String.split(username, "@", parts: 2) do
      [user, _domain] -> user
      [user] -> user
    end
  end

  def subscriber_of(other), do: other

  # Digest responses are hex; RFC 7616 lets an implementation emit either case and
  # a provisioning tool may well have stored an upper-case HA1.
  defp normalize_hex(v) when is_binary(v), do: String.downcase(v)
  defp normalize_hex(_), do: ""

  defp req_method(req), do: Map.get(req, :method, :REGISTER)

  # HA1 source: explicit opt, else an app-env override (tests), else the DB.
  defp lookup(username, realm, opts) do
    fun = Keyword.get(opts, :ha1_lookup) || Application.get_env(:kelixip, :authdb_ha1_lookup)

    case fun do
      f when is_function(f, 2) -> f.(username, realm)
      _ -> lookup_ha1(username, realm)
    end
  end

  # anti-replay: only meaningful with qop; parse the hex nc and check the cache
  defp check_nc(%{"qop" => qop, "nonce" => nonce, "nc" => nc})
       when is_binary(qop) and qop != "" do
    case Integer.parse(nc || "", 16) do
      {n, _} ->
        if Process.whereis(Kelix.NonceCache), do: Kelix.NonceCache.check_nc(nonce, n), else: :ok

      :error ->
        :ok
    end
  end

  defp check_nc(_auth), do: :ok

  defp nonce_opts(opts) do
    Keyword.take(opts, [:now, :max_age, :secret])
  end

  defp secure_equal?(a, b) when is_binary(a) and is_binary(b) and byte_size(a) == byte_size(b),
    do: :crypto.hash_equals(a, b)

  defp secure_equal?(_, _), do: false

  # ── the service: the live view and the `user …` commands ────────────────────
  #
  # The verdict facades never come here — a REGISTER is not queued behind a
  # kelictl command. What runs in this process is the /users panel's subscription
  # and the account writes, which must be serialized (the push goes out in the
  # same breath as the write that caused it).

  @doc false
  def start_link(config \\ %{}), do: GenServer.start_link(__MODULE__, config, name: __MODULE__)

  @impl GenServer
  def init(_config), do: {:ok, %{subs: %{}}}

  @impl GenServer
  def handle_call({:control, command, args}, _from, state) do
    case user_command(command, args) do
      {:ok, result, pushes} ->
        Enum.each(pushes, fn {domain, msg} -> push_subs(state, domain, msg) end)
        {:reply, {:ok, result}, state}

      {:ok, result} ->
        {:reply, {:ok, result}, state}

      {:error, _} = error ->
        {:reply, error, state}
    end
  end

  # The snapshot and the registration in one call, so no change falls between
  # them. Without a link to the base at all, the answer is "no owner, no rows";
  # a base that does not answer the SELECT is `{:error, :down}`.
  def handle_call({:subscribe_subscribers, domain, pid}, _from, state) when is_pid(pid) do
    if Process.whereis(Pool.conn()) == nil do
      {:reply, {:ok, %{domain: domain, owner: nil, subscribers: []}}, state}
    else
      case Users.list(domain) do
        {:ok, rows} ->
          mon = Process.monitor(pid)

          subs =
            Map.update(state.subs, pid, %{mon: mon, domains: MapSet.new([domain])}, fn sub ->
              %{sub | mon: mon, domains: MapSet.put(sub.domains, domain)}
            end)

          {:reply, {:ok, %{domain: domain, owner: self(), subscribers: rows}}, %{state | subs: subs}}

        {:error, _reason} ->
          {:reply, {:error, :down}, state}
      end
    end
  end

  def handle_call({:unsubscribe_subscribers, domain, pid}, _from, state) when is_pid(pid) do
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

  @impl GenServer
  # a live-view subscriber went away: its subscription ends with it
  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    case Map.get(state.subs, pid) do
      %{mon: ^ref} -> {:noreply, %{state | subs: Map.delete(state.subs, pid)}}
      _ -> {:noreply, state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  # ── the `user …` commands ────────────────────────────────────────────────────
  #
  # Same refusal order as kelescope's stub: the base, the arguments, the
  # domain, then the write.

  defp user_command(command, args) do
    with :ok <- base_up() do
      do_user_command(command, args)
    end
  end

  defp base_up do
    case Users.probe() do
      :ok -> :ok
      {:error, _reason} -> {:error, :down}
    end
  end

  defp do_user_command("user list", args) do
    case Map.get(args, "domain") do
      nil ->
        list_reply(nil)

      domain when is_binary(domain) ->
        case served_domain(domain) do
          {:ok, canonical} -> list_reply(canonical)
          {:error, :unknown_domain} -> {:error, :unknown_domain}
        end

      _other ->
        {:error, :invalid}
    end
  end

  defp do_user_command("user show", args) do
    case find_target(Map.get(args, "aor")) do
      {:ok, username, canonical} ->
        case Users.find(username, canonical) do
          {:ok, row} -> {:ok, row}
          :notfound -> {:error, :not_found}
          {:error, _reason} -> {:error, :down}
        end

      :not_found ->
        {:error, :not_found}
    end
  end

  defp do_user_command("user create", args) do
    admin = Map.get(args, "admin")
    aor = Users.aor_arg(args)
    password = Map.get(args, "password")

    result =
      cond do
        is_nil(aor) or is_nil(password) or password == "" ->
          {:error, :invalid}

        true ->
          case Users.split_aor(aor) do
            nil ->
              {:error, :invalid}

            {username, domain_part} ->
              case served_domain(domain_part) do
                {:error, :unknown_domain} ->
                  {:error, :unknown_domain}

                {:ok, canonical} ->
                  case Users.find(username, canonical) do
                    {:ok, _row} ->
                      {:error, :exists}

                    :notfound ->
                      ha1 = SIP.Auth.compute_ha1(hash_algorithm(cfg()), username, canonical, password)

                      case Users.insert(username, canonical, ha1) do
                        :ok ->
                          row = %{username: username, domain: canonical, ha1_set: true}
                          {:ok, %{aor: Users.aor_of(username, canonical)}, [{canonical, {:upsert, row}}]}

                        {:error, _reason} ->
                          {:error, :down}
                      end

                    {:error, _reason} ->
                      {:error, :down}
                  end
              end
          end
      end

    audit("user create", aor, admin, result)
  end

  defp do_user_command("user update", args) do
    admin = Map.get(args, "admin")
    aor = Map.get(args, "aor") || ""
    new_aor = Map.get(args, "new_aor")
    password = Map.get(args, "password")

    result =
      cond do
        new_aor in [nil, ""] and (is_nil(password) or password == "") ->
          {:error, :invalid}

        true ->
          case find_target(aor) do
            :not_found ->
              {:error, :not_found}

            {:ok, username, canonical} ->
              case Users.find(username, canonical) do
                :notfound ->
                  {:error, :not_found}

                {:error, _reason} ->
                  {:error, :down}

                {:ok, row} ->
                  with {:ok, target} <- moved_target(row, new_aor) do
                    apply_update(row, target, password)
                  end
              end
          end
      end

    audit("user update", aor, admin, result)
  end

  defp do_user_command("user delete", args) do
    admin = Map.get(args, "admin")
    aor = Map.get(args, "aor") || ""

    result =
      case find_target(aor) do
        :not_found ->
          {:error, :not_found}

        {:ok, username, canonical} ->
          case Users.find(username, canonical) do
            :notfound ->
              {:error, :not_found}

            {:error, _reason} ->
              {:error, :down}

            {:ok, _row} ->
              case Users.delete(username, canonical) do
                :ok ->
                  {:ok, %{aor: Users.aor_of(username, canonical), deleted: true},
                   [{canonical, {:remove, Users.aor_of(username, canonical)}}]}

                {:error, _reason} ->
                  {:error, :down}
              end
          end
      end

    audit("user delete", aor, admin, result)
  end

  defp do_user_command(command, _args), do: {:error, {:unknown_command, command}}

  defp list_reply(domain) do
    case Users.list(domain) do
      {:ok, rows} -> {:ok, rows}
      {:error, _reason} -> {:error, :down}
    end
  end

  # The `aor` of a show/update/delete: split, and the domain folded to the
  # canonical name when this node serves it. An unserved domain is :not_found
  # here (there is no account to name on it), not :unknown_domain — that refusal
  # belongs to the writes that would create one.
  defp find_target(aor) do
    case Users.split_aor(aor) do
      nil ->
        :not_found

      {username, domain_part} ->
        case served_domain(domain_part) do
          {:ok, canonical} -> {:ok, username, canonical}
          {:error, :unknown_domain} -> :not_found
        end
    end
  end

  # Where `new_aor` lands: the account kept (nil target) when `new_aor` is absent
  # or the account's own AOR, renamed/moved otherwise — refused when it is not
  # an AOR, names an unserved domain, or is already taken.
  defp moved_target(_row, new_aor) when new_aor in [nil, ""], do: {:ok, nil}

  defp moved_target(row, new_aor) do
    if new_aor == Users.aor_of(row.username, row.domain) do
      {:ok, nil}
    else
      case Users.split_aor(new_aor) do
        nil ->
          {:error, :invalid}

        {username, domain_part} ->
          case served_domain(domain_part) do
            {:error, :unknown_domain} ->
              {:error, :unknown_domain}

            {:ok, canonical} ->
              case Users.find(username, canonical) do
                {:ok, _row} -> {:error, :exists}
                :notfound -> {:ok, %{username: username, domain: canonical}}
                {:error, _reason} -> {:error, :down}
              end
          end
      end
    end
  end

  defp apply_update(row, target, password) do
    {new_username, new_domain} =
      case target do
        nil -> {row.username, row.domain}
        %{username: u, domain: d} -> {u, d}
      end

    changes =
      if target do
        %{"username" => new_username, "domain" => new_domain}
      else
        %{}
      end

    # The HA1 is re-salted with the account's (possibly new) realm — the realm
    # is the domain's canonical name. Without a new password there is no
    # cleartext to re-hash with, so the stored HA1 is kept as it is.
    changes =
      if is_binary(password) and password != "" do
        ha1 = SIP.Auth.compute_ha1(hash_algorithm(cfg()), new_username, new_domain, password)
        Map.put(changes, "ha1", ha1)
      else
        changes
      end

    case Users.update(row.username, row.domain, changes) do
      :ok ->
        new_row = %{
          username: new_username,
          domain: new_domain,
          ha1_set: if(is_binary(password) and password != "", do: true, else: row.ha1_set)
        }

        pushes =
          if target do
            [
              {row.domain, {:remove, Users.aor_of(row.username, row.domain)}},
              {new_domain, {:upsert, new_row}}
            ]
          else
            [{new_domain, {:upsert, new_row}}]
          end

        {:ok, %{aor: Users.aor_of(new_username, new_domain)}, pushes}

      {:error, _reason} ->
        {:error, :down}
    end
  end

  # The domain of an AOR, folded to the canonical name when this node serves it
  # (name or alias, any case) — the same reading the router makes, and the realm
  # the accounts are keyed on. Without the domain table (a bare unit test) there
  # is nothing to check and the name is taken as given.
  defp served_domain(domain) when is_binary(domain) do
    if Process.whereis(Kelix.Domains) do
      canonical = Kelix.Domains.nominal(domain)

      if Enum.any?(Kelix.Domains.current().domains, &(&1.name == canonical)),
        do: {:ok, canonical},
        else: {:error, :unknown_domain}
    else
      {:ok, domain}
    end
  end

  # The audit line: the command, the AOR it was about, who ran it, what came of
  # it. Never the args — the cleartext password of create/update is in them,
  # and a result carries no secret (a row is username + domain + ha1_set).
  defp audit(command, aor, admin, result) do
    Logger.info(
      module: __MODULE__,
      message:
        "auth_db #{command} aor=#{aor} by admin=#{admin || "unknown"}: #{inspect(result)}"
    )

    result
  end

  # ── the live-view push ───────────────────────────────────────────────────────

  defp push_subs(state, domain, msg) do
    for {pid, %{domains: domains}} <- state.subs, MapSet.member?(domains, domain) do
      send(pid, {:kelix_subscribers, domain, msg})
    end

    :ok
  end
end
