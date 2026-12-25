defmodule Kelix.DB.Pool do
  @moduledoc """
  How a kelixip module opens its SQL link: which driver, on which transport, and
  what its `show` command reports about it. Written once, for every module that
  keeps data in SQL (`auth_db`, the Silo, the `conversation` store).

  The code is shared, **the connection never is**: each module starts a pool of
  its own, under a name of its own, on its own account —

      Kelix.DB.Pool.child_spec(config, name: Kelix.Mod.AuthDb.Conn, label: "auth_db")
      Kelix.DB.Pool.child_spec(config, name: Kelix.Mod.Silo.Conn, label: "silo")

  — because the databases may differ, the grants must (the subscriber base is
  read-only, the Silo writes), and one module's load must not queue another's
  queries (DESIGN-CHAT.md, *Horizontal scale*).

  The link is a **permanent MyXQL or Postgrex `DBConnection` pool**. Its
  `pool_size` connections are opened once, kept open (DBConnection pings the idle
  ones), and re-established with backoff — a query never connects.

  ## Which driver

  `driver` in the module's block selects the engine: `"mysql"` (default,
  MariaDB/MySQL, `MyXQL`) or `"postgres"` (PostgreSQL, `Postgrex`) — `driver/1`
  reads the block, `driver_module/1` resolves it to the module. Both drivers take
  the same connection options (`hostname`, `port`, `database`, `username`,
  `password`, `connect_timeout`, and the merged `ssl:` keyword form below). The
  pool and its options are shared; only the synchronous probe calls each driver's
  own handshake so the original TLS error is preserved. The default port
  (`3306` / `5432`) and SQL placeholder syntax (`?` vs `$1`) also differ.

  ## Defaults from `[database]`

  An optional `[database]` block in `config.toml` says **where and how** —
  `driver`, `host`, `port`, `ssl`, `ssl_verify`, `ssl_ca_cert_file`,
  `allow_insecure_db_connection`, `connect_timeout_ms` — and every SQL module's
  block inherits it, key by key, its own keys winning (`with_defaults/1`). It
  never says **who**: `database`, `username` and `password` are each module's,
  since one account for two modules is the grant the design refuses. Nor
  `pool_size`, which sizes one module's load.

  ## TLS first, cleartext only when the block says so

  TLS is **always tried first**, whether or not the block mentions it: an operator
  who configured nothing gets an encrypted and authenticated link. Cleartext
  requires `allow_insecure_db_connection = true` **and** an explicit, structural
  TLS refusal from the driver. Certificate/hostname errors and indeterminate
  failures never fall back; `ssl = false` with the same flag is the direct,
  intentional cleartext configuration.

  The choice is made by a **synchronous driver handshake**, not by starting a
  pool whose asynchronous backoff could hide the original error. `negotiate/2`
  opens one throwaway connection and distinguishes:

    * the server completes TLS → TLS, and that is the end of it;
    * the server explicitly refuses TLS but answers in clear → the fallback case,
      taken only when the block allows it, and logged as the downgrade it is;
    * TLS fails for any other reason, or neither transport answers → the preferred
      TLS transport is kept and DBConnection retries in the background. Downgrading
      here could turn an attack or transient outage into a permanent cleartext link.

  The transport is therefore decided at **start**, which is also what a
  `systemctl restart kelixip` or a `kelictl module reload <name>` re-does.

  ## Certificate verification

  Verification is on by default: `verify_peer`, the public Certifi bundle and a
  DNS hostname check, or an `iPAddress SAN` check for an IP literal. A readable
  `ssl_ca_cert_file` replaces the public bundle with that private CA only; the two
  stores are never unioned. `ssl_verify = false` is the separate, explicit opt-out
  for a self-signed development server, logged here and reported as `disabled` in
  `show`. `allow_insecure_db_connection` does not disable certificate verification.
  """
  require Logger
  import MyXQL.Protocol.Records, only: [err_packet: 0]

  @default_pool_size 4
  @default_connect_timeout_ms 5_000
  @default_port_mysql 3306
  @default_port_postgres 5432

  # Backstop around the driver's own connect/handshake timeouts. The probe runs
  # synchronously on the boot path; it is not a pool waiting in async backoff.
  @probe_handshake_grace_ms 4_000

  @doc """
  The keys a `[database]` block may carry: where the server is and how to reach
  it, never whose account it is.
  """
  @spec default_keys() :: [String.t()]
  def default_keys,
    do:
      ~w(driver host port ssl ssl_verify ssl_ca_cert_file allow_insecure_db_connection connect_timeout_ms)

  @typedoc """
  What the negotiation settled on. The two `tls_*` verdicts say which transport
  and certificate POLICY the pool uses — not that a handshake is currently
  working: a TLS server that is down leaves `:tls_*` here and `state: :down` in
  `describe/3`. `:tls_verified` means verification is required; it is not a claim
  that a certificate was successfully validated.
  """
  @type verdict :: :tls_verified | :tls_unverified | :cleartext_fallback | :cleartext_configured

  @typedoc """
  How a module names its pool:

    * `:name` — the registered name its queries use (required);
    * `:label` — the module's name, in the log lines and in the block they point
      at (`[module.<label>]`); `"db"` by default;
    * `:publish_as` — the application-env key the descriptor is published under,
      which `describe/3` reads back (`:name` by default);
    * `:descriptor` — `fn config, verdict -> map end`, to add the module's own
      fields to `descriptor/2`'s (default: `descriptor/2` alone).
  """
  @type opts :: keyword

  # ── configuration ────────────────────────────────────────────────────────────

  @doc """
  A module's block with the `[database]` defaults under it: each key of
  `default_keys/0` the block does not set is taken from `[database]`.

  `defaults` is the `[database]` block, read from the running `Kelix.Config`
  when not given; with none running (a unit test, a preflight) the block is
  returned as it is.
  """
  @spec with_defaults(map, map) :: map
  def with_defaults(block, defaults \\ defaults()) when is_map(block) and is_map(defaults) do
    defaults
    |> Map.take(default_keys())
    |> Map.merge(block)
  end

  defp defaults do
    if Process.whereis(Kelix.Config),
      do: Map.get(Kelix.Config.current(), :database, %{}),
      else: %{}
  end

  @doc """
  The keys of a module block that describe its link, `[database]`'s and the
  account's: what `validate/2` checks, and what a module adds its own keys to.
  """
  @spec link_keys() :: [String.t()]
  def link_keys,
    do: default_keys() ++ ~w(database username password pool_size call_timeout_ms)

  @doc """
  Check the link keys of a module block (read over `[database]` by the caller):
  the account named, the driver known, the types right, and a cleartext link
  confirmed. `label` names the module in the messages. Unknown keys are the
  module's to refuse, since only it knows its own.

  `allow_insecure_db_connection` is the ONE gate to a cleartext link, so `ssl =
  false` — which asks for exactly that, directly — goes through it too. Two
  independent ways to end up unencrypted would make the key mean nothing, and a
  `show` could no longer be read as "cleartext ⇒ somebody confirmed it".
  `ssl_verify = false` is a different exception: it disables certificate and
  hostname verification but stays encrypted, and never authorizes cleartext.
  A configured CA must be a readable file; invalid values never select Certifi.
  """
  @spec validate(map, String.t()) :: :ok | {:error, String.t()}
  def validate(config, label) when is_map(config) do
    with :ok <- required_string(config, "database"),
         :ok <- required_string(config, "username"),
         :ok <- driver_ok(config),
         :ok <- bool_ok(config, "ssl"),
         :ok <- bool_ok(config, "ssl_verify"),
         :ok <- bool_ok(config, "allow_insecure_db_connection"),
         :ok <- ca_file_ok(config),
         :ok <- cleartext_confirmed(config, label),
         :ok <- pos_int_ok(config, "port"),
         :ok <- pos_int_ok(config, "call_timeout_ms"),
         :ok <- pos_int_ok(config, "pool_size") do
      pos_int_ok(config, "connect_timeout_ms")
    end
  end

  defp required_string(config, key) do
    case Map.get(config, key) do
      v when is_binary(v) and v != "" -> :ok
      _ -> {:error, "#{key} is required (non-empty string)"}
    end
  end

  defp driver_ok(config) do
    case Map.get(config, "driver") do
      nil -> :ok
      d when d in ["mysql", "postgres"] -> :ok
      _ -> {:error, "driver must be one of mysql|postgres"}
    end
  end

  defp bool_ok(config, key) do
    case Map.get(config, key) do
      nil -> :ok
      v when is_boolean(v) -> :ok
      _ -> {:error, "#{key} must be a boolean"}
    end
  end

  defp ca_file_ok(config) do
    case ca_file(config) do
      {:ok, _path} -> :ok
      {:error, message} -> {:error, message}
    end
  end

  # Missing and empty mean the public bundle. Any other invalid value is an
  # error: it must never fall through to a wider trust store by accident.
  defp ca_file(config) do
    case Map.get(config, "ssl_ca_cert_file") do
      value when value in [nil, ""] ->
        {:ok, nil}

      path when is_binary(path) ->
        if File.regular?(path),
          do: {:ok, path},
          else: {:error, "ssl_ca_cert_file is not a readable file: #{path}"}

      _other ->
        {:error, "ssl_ca_cert_file must be a readable path string"}
    end
  end

  defp cleartext_confirmed(config, label) do
    if Map.get(config, "ssl") == false and not insecure_allowed?(config) do
      {:error,
       "ssl = false asks for a CLEARTEXT link to the #{label} database: confirm it with " <>
         "allow_insecure_db_connection = true, or drop the key to let TLS be negotiated"}
    else
      :ok
    end
  end

  defp pos_int_ok(config, key) do
    case Map.get(config, key) do
      nil -> :ok
      v when is_integer(v) and v > 0 -> :ok
      _ -> {:error, "#{key} must be a positive integer"}
    end
  end

  @doc "Which SQL driver the block asks for: `:mysql` (default) or `:postgres`."
  @spec driver(map) :: :mysql | :postgres
  def driver(config) do
    case Map.get(config, "driver") do
      "postgres" -> :postgres
      _ -> :mysql
    end
  end

  @doc "The driver module `driver/1`'s result resolves to."
  @spec driver_module(:mysql | :postgres) :: module
  def driver_module(:mysql), do: MyXQL
  def driver_module(:postgres), do: Postgrex

  @doc "Does the block allow a cleartext link?"
  @spec insecure_allowed?(map) :: boolean
  def insecure_allowed?(config), do: Map.get(config, "allow_insecure_db_connection") == true

  # ── starting ─────────────────────────────────────────────────────────────────

  @doc "A supervised child spec for the pool `opts` names (see `t:opts/0`)."
  @spec child_spec(map, opts) :: Supervisor.child_spec()
  def child_spec(config, opts) do
    name = Keyword.fetch!(opts, :name)
    %{id: name, start: {__MODULE__, :start_link, [config, opts]}}
  end

  @doc """
  Negotiate the transport, publish the descriptor `show` reads, and start the pool.

  Returns whatever the resolved driver's `start_link/1` returns — including
  `{:ok, pid}` when the database is unreachable, which is deliberate: a base that
  is down must not abort the node's boot, it must make the module's queries fail
  until it comes back.
  """
  @spec start_link(map, opts) :: {:ok, pid} | {:error, term}
  def start_link(config, opts) do
    name = Keyword.fetch!(opts, :name)
    {verdict, transport_opts} = negotiate(config, opts)
    describe_fun = Keyword.get(opts, :descriptor, &descriptor/2)

    Application.put_env(
      :kelixip,
      Keyword.get(opts, :publish_as, name),
      describe_fun.(config, verdict)
    )

    driver_module(driver(config)).start_link(
      [name: name, pool_size: pool_size(config)] ++ driver_opts(config, transport_opts)
    )
  end

  @doc """
  Which transport to open the pool on, as `{verdict, driver_opts}` (see the
  moduledoc for the decision procedure).

  `opts[:probe]` replaces the live probe with `fn config, driver_opts -> :ok |
  {:error, reason} end` — what lets every branch of the decision be tested
  without a server that refuses TLS on demand. `opts[:label]` names the module in
  the log lines.
  """
  @spec negotiate(map, keyword) :: {verdict, keyword}
  def negotiate(config, opts \\ []) do
    label = Keyword.get(opts, :label, "db")

    if Map.get(config, "ssl") == false do
      # An operator asking for cleartext outright. The module's `validate_config/1`
      # has already refused this unless `allow_insecure_db_connection` confirms it,
      # so there is nothing left to negotiate — and nothing to probe either.
      {:cleartext_configured, []}
    else
      tls = tls_opts(config)

      case run_probe(config, tls, opts) do
        :ok -> {tls_verdict(config), tls}
        {:error, reason} -> after_tls_failed(config, tls, reason, opts, label)
      end
    end
  end

  defp run_probe(config, transport_opts, opts) do
    case Keyword.get(opts, :probe) do
      fun when is_function(fun, 2) -> fun.(config, transport_opts)
      _ -> probe(config, transport_opts)
    end
  end

  # Cleartext is a separate, explicit availability exception. It requires BOTH
  # the operator's consent and a structural, driver-specific refusal of TLS.
  # Certificate/hostname errors and indeterminate failures never even probe in
  # clear. A forged refusal is still possible on an attackable network: the flag
  # consents to that downgrade, it is not a MITM defence.
  defp after_tls_failed(config, tls, tls_error, opts, label) do
    cond do
      not insecure_allowed?(config) ->
        log_no_fallback(config, label, tls_error)
        {tls_verdict(config), tls}

      not tls_explicitly_refused?(tls_error) ->
        log_no_fallback(config, label, tls_error)
        {tls_verdict(config), tls}

      run_probe(config, [], opts) == :ok ->
        log_fallback(label, tls_error)
        {:cleartext_fallback, []}

      true ->
        log_unreachable(label, tls_error)
        {tls_verdict(config), tls}
    end
  end

  defp tls_explicitly_refused?(:server_does_not_support_ssl), do: true

  defp tls_explicitly_refused?(%Postgrex.Error{message: "ssl not available", postgres: pg})
       when is_nil(pg),
       do: true

  defp tls_explicitly_refused?(_reason), do: false

  defp log_fallback(label, tls_error) do
    Logger.warning(
      module: __MODULE__,
      message:
        "#{label}: the database refused TLS (#{reason_text(tls_error)}) but answers " <>
          "in clear — falling back to a CLEARTEXT link, as allow_insecure_db_connection " <>
          "permits. The DB password and everything the base returns cross the network " <>
          "unencrypted."
    )
  end

  defp log_unreachable(label, tls_error) do
    Logger.error(
      module: __MODULE__,
      message:
        "#{label}: the database explicitly refused TLS (#{reason_text(tls_error)}) " <>
          "and did not answer the permitted cleartext probe — keeping TLS and retrying"
    )
  end

  defp log_no_fallback(config, label, tls_error) do
    Logger.error(
      module: __MODULE__,
      message:
        "#{label}: TLS to the database failed (#{reason_text(tls_error)}); keeping TLS. " <>
          "Automatic CLEARTEXT fallback requires allow_insecure_db_connection = true " <>
          "AND an explicit server refusal; certificate/hostname errors and indeterminate " <>
          "failures never fall back. For intentional cleartext, set ssl = false with " <>
          "allow_insecure_db_connection = true in [module.#{label}] or [database]."
    )

    # HIGH-04: TLS failed for a reason that is NOT the server's explicit refusal
    # — the shape a man in the middle stripping TLS or presenting a forged
    # certificate has. The link stays TLS and every query fails, which the
    # operator sees; this line is what the security log and alerting see. The
    # database host is written only when it is an address literal, like every
    # `src` on an incident line.
    Elixip.Security.report(%Elixip.Security.Incident{
      type: :transport_error,
      src: ip_literal(host(config)),
      port: port(config),
      proto: "SQL",
      realm: label,
      reason: :tls_verify
    })
  end

  # `host` as written in the configuration, or nil when it is a name rather
  # than an address: an incident line never carries a hostname where the
  # contract says `src` is an address.
  defp ip_literal(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, ip} -> ip
      _ -> nil
    end
  end

  defp ip_literal(_), do: nil

  # ── probing ──────────────────────────────────────────────────────────────────

  # Prove a transport with one throwaway, synchronous driver handshake.
  #
  # It runs in a bounded process of its own. The socket belongs to that process,
  # so killing a stuck probe closes it; successful probes disconnect explicitly.
  defp probe(config, transport_opts) do
    # The bound is a backstop around the driver's own connect/handshake timeouts.
    # Reaching it means the driver hung past the time budget allowed at boot.
    case bounded(fn -> do_probe(config, transport_opts) end, probe_bound(config)) do
      {:ok, verdict} -> verdict
      {:exit, reason} -> {:error, {:probe_died, reason}}
      :timeout -> {:error, :timeout}
    end
  end

  defp do_probe(config, transport_opts) do
    opts = driver_opts(config, transport_opts)

    case driver(config) do
      :mysql -> probe_mysql(opts)
      :postgres -> probe_postgres(opts)
    end
  rescue
    e -> {:error, e}
  end

  # Synchronous driver handshakes preserve the original reason. Starting a
  # DBConnection pool here would return before the handshake and retry in async
  # backoff, losing the distinction between "TLS refused" and "certificate bad".
  defp probe_mysql(opts) do
    case MyXQL.Client.connect(opts) do
      {:ok, %MyXQL.Client{} = client} ->
        MyXQL.Client.disconnect(client)
        :ok

      # The server answered with its OWN error packet (bad credentials, unknown
      # database…): the transport worked and cleartext would not fix the account.
      # Depending on the handshake stage MyXQL returns that record in :ok or :error.
      {:ok, err_packet()} ->
        :ok

      {:error, err_packet()} ->
        :ok

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp probe_postgres(opts) do
    opts
    |> Postgrex.Utils.default_opts()
    |> Postgrex.Protocol.connect()
    |> case do
      {:ok, state} ->
        # The probe issued no query, so there is nothing to cancel. Clearing the
        # key keeps Protocol.disconnect/2 from opening a SECOND TCP connection
        # just to send a cancel request; it still terminates and cleans this one.
        state = %{state | connection_key: nil}

        Postgrex.Protocol.disconnect(
          %DBConnection.ConnectionError{message: "TLS probe complete"},
          state
        )

        :ok

      # A server error during startup proves that the transport worked. In
      # particular, %Postgrex.Error{message: "ssl not available"} has postgres:
      # nil and stays an error: it is the explicit refusal allowed to fall back.
      {:error, %Postgrex.Error{postgres: pg}} when is_map(pg) ->
        :ok

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp probe_bound(config), do: connect_timeout(config) + @probe_handshake_grace_ms

  # Run `fun` in a process of its own, bounded, with nothing linked back to us:
  # whatever it does — block for ever, exit — cannot take the caller with it.
  # `{:ok, result}` / `{:exit, reason}` / `:timeout`.
  defp bounded(fun, timeout) do
    parent = self()
    ref = make_ref()
    {pid, mon} = spawn_monitor(fn -> send(parent, {ref, fun.()}) end)

    receive do
      {^ref, result} ->
        Process.demonitor(mon, [:flush])
        {:ok, result}

      {:DOWN, ^mon, :process, ^pid, reason} ->
        {:exit, reason}
    after
      timeout ->
        Process.exit(pid, :kill)
        Process.demonitor(mon, [:flush])
        :timeout
    end
  end

  # ── what `show` reports ───────────────────────────────────────────────────────

  @doc """
  What the link IS, as a module's `show` reports it: where it points and how it
  is protected.

  Deliberately **not** the password — this map is printed by `kelictl` and
  returned by the REST API, and a secret that is never put in it cannot leak out
  of it.
  """
  @spec descriptor(map, verdict) :: map
  def descriptor(config, verdict) do
    %{
      host: host(config),
      port: port(config),
      database: config["database"],
      username: config["username"],
      driver: driver(config),
      tls: tls?(verdict),
      certificate: certificate(verdict),
      transport: transport_text(verdict),
      pool_size: pool_size(config),
      query_timeout_ms: query_timeout(config)
    }
  end

  @doc """
  The running link published under `key`, queried through the pool `conn`:
  where it points, whether it is encrypted, and whether it answers **right now**.

  The state is a live `SELECT 1`, not a cached flag — "is the base answering" is
  the question the command exists for, and a flag would answer it as of boot. It
  is bounded by the query timeout plus a small margin, so the command answers
  even when the pool does not. `label` names the module when it is not loaded.
  """
  @spec describe(term, atom, String.t()) :: map
  def describe(key, conn, label) do
    case Application.get_env(:kelixip, key) do
      %{} = descriptor -> Map.merge(descriptor, state(descriptor, conn))
      _ -> %{state: :down, error: "the #{label} module is not loaded"}
    end
  end

  @doc """
  `describe/3`, plus what the module's store says it holds: `held` is run beside
  the live `SELECT 1` — not after it, so a stuck pool costs one timeout, not two —
  and bounded by `timeout_ms`. Its `{:ok, map}` is merged in; anything else, or no
  answer in time, contributes nothing: `state` and `error` already say why.
  """
  @spec describe(term, atom, String.t(), (-> {:ok, map} | term), pos_integer) :: map
  def describe(key, conn, label, held, timeout_ms) when is_function(held, 0) do
    parent = self()
    ref = make_ref()

    {pid, mon} =
      spawn_monitor(fn -> send(parent, {ref, bounded(held, timeout_ms)}) end)

    link = describe(key, conn, label)

    receive do
      {^ref, {:ok, {:ok, %{} = stats}}} ->
        Process.demonitor(mon, [:flush])
        Map.merge(link, stats)

      {^ref, _failed} ->
        Process.demonitor(mon, [:flush])
        link

      {:DOWN, ^mon, :process, ^pid, _reason} ->
        link
    end
  end

  defp state(descriptor, conn) do
    timeout = descriptor.query_timeout_ms

    if Process.whereis(conn) == nil do
      %{state: :down, error: "the connection pool is not running"}
    else
      # Bounded from the outside, and deliberately not by the driver's `:timeout`
      # alone: that one covers a slow SERVER, while a checkout waits on the POOL
      # PROCESS and that wait has no deadline of its own
      # (`DBConnection.Holder.checkout_call/5` blocks until the pool answers).
      # `show` is the command an operator runs when things are stuck, so it must
      # answer "down, and here is why" rather than join whatever is stuck.
      case bounded(fn -> query(descriptor.driver, conn, timeout) end, timeout + 500) do
        {:ok, {:ok, _result}} -> %{state: :up}
        {:ok, {:error, reason}} -> %{state: :down, error: reason_text(reason)}
        {:exit, reason} -> %{state: :down, error: reason_text(reason)}
        :timeout -> %{state: :down, error: "the pool did not answer within #{timeout} ms"}
      end
    end
  end

  defp query(driver, conn, timeout) do
    driver_module(driver).query(conn, "SELECT 1", [], timeout: timeout)
  rescue
    e -> {:error, e}
  end

  defp tls?(verdict), do: verdict in [:tls_verified, :tls_unverified]

  # These describe the configured policy, not a handshake that may have failed;
  # `describe/3` adds the independent live `state`.
  defp certificate(:tls_verified), do: "required"
  defp certificate(:tls_unverified), do: "disabled"
  defp certificate(_cleartext), do: "-"

  defp transport_text(:tls_verified),
    do: "TLS, server certificate and hostname verification required"

  defp transport_text(:tls_unverified),
    do: "TLS, server certificate and hostname verification DISABLED (ssl_verify = false)"

  defp transport_text(:cleartext_fallback),
    do: "cleartext — the server refused TLS, allowed by allow_insecure_db_connection"

  defp transport_text(:cleartext_configured), do: "cleartext — configured (ssl = false)"

  # ── driver options (MyXQL and Postgrex agree on all of this) ────────────────

  defp driver_opts(config, transport_opts) do
    [
      hostname: host(config),
      port: port(config),
      database: config["database"],
      username: config["username"],
      password: config["password"],
      connect_timeout: connect_timeout(config)
    ] ++ transport_opts
  end

  # TLS options in MyXQL's and Postgrex's CURRENT shared spelling: a keyword list
  # under `:ssl`. MyXQL's old `ssl: true` + `ssl_opts:` pair logs a deprecation
  # warning on every connect, and a bare `ssl: true` raises a MatchError inside
  # MyXQL 0.8.2 — so the list form is the only one to use. Both drivers merge
  # `verify_peer` + the hostname match under it, and what we pass wins.
  defp tls_opts(config) do
    verify = tls_verify!(config)

    ca =
      case ca_file(config) do
        {:ok, path} -> path
        {:error, message} -> raise ArgumentError, message
      end

    if verify do
      [ssl: verified_tls_opts(config, ca)]
    else
      Logger.warning(
        module: __MODULE__,
        message:
          "ssl_verify = false disables SQL server certificate and hostname " <>
            "verification; this is an explicit insecure exception"
      )

      [ssl: [verify: :verify_none]]
    end
  end

  defp tls_verify!(config) do
    case Map.get(config, "ssl_verify", true) do
      value when is_boolean(value) ->
        value

      other ->
        raise ArgumentError, "ssl_verify must be true or false, got: #{inspect(other)}"
    end
  end

  defp verified_tls_opts(config, ca) do
    # :ssl unions cacertfile and cacerts. Keep them mutually exclusive: naming a
    # private CA must not silently leave every public root trusted as well.
    trust = if ca, do: [cacertfile: ca], else: [cacerts: :certifi.cacerts()]
    common = [verify: :verify_peer, depth: 3] ++ trust
    host = host(config)

    case :inet.parse_strict_address(String.to_charlist(host)) do
      {:ok, ip} ->
        # MyXQL/Postgrex upgrade an already-connected TCP socket. Disabling SNI
        # there also disables OTP's automatic hostname check, so supply the IP
        # check ourselves at valid_peer. This avoids sending a non-RFC 6066 IP
        # literal in SNI without weakening authentication.
        verify_fun = fn _otp_cert, der_cert, event, state ->
          verify_ip_event(der_cert, event, state, ip)
        end

        common ++ [server_name_indication: :disable, verify_fun: {verify_fun, nil}]

      _ ->
        common ++
          [
            server_name_indication: String.to_charlist(host),
            customize_hostname_check: [
              match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
            ]
          ]
    end
  end

  # Same fail-closed behaviour as OTP's default verify_fun, plus the explicit
  # iPAddress SAN check for the SNI-disabled literal-IP case.
  defp verify_ip_event(_der, {:bad_cert, _reason} = reason, _state, _ip), do: {:fail, reason}
  defp verify_ip_event(_der, {:extension, _extension}, state, _ip), do: {:unknown, state}
  defp verify_ip_event(_der, :valid, state, _ip), do: {:valid, state}

  defp verify_ip_event(der, :valid_peer, state, ip) do
    opts = [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]

    if :public_key.pkix_verify_hostname(der, [{:ip, ip}], opts) do
      {:valid, state}
    else
      {:fail, {:bad_cert, :hostname_check_failed}}
    end
  end

  defp verify_ip_event(_der, event, _state, _ip),
    do: {:fail, {:bad_cert, {:unexpected_verify_event, event}}}

  defp tls_verdict(config) do
    if tls_verify!(config), do: :tls_verified, else: :tls_unverified
  end

  defp host(config), do: config["host"] || "127.0.0.1"

  defp port(config) do
    config["port"] ||
      case driver(config) do
        :mysql -> @default_port_mysql
        :postgres -> @default_port_postgres
      end
  end

  defp pool_size(config), do: config["pool_size"] || @default_pool_size
  defp connect_timeout(config), do: config["connect_timeout_ms"] || @default_connect_timeout_ms

  defp query_timeout(config),
    do: config["call_timeout_ms"] || Kelix.Module.default_call_timeout_ms()

  # One line, bounded: a DBConnection error message is a paragraph of advice, and
  # `show` is a status view, not a log.
  defp reason_text(reason) do
    reason
    |> message()
    |> String.split("\n")
    |> hd()
    |> String.slice(0, 200)
  end

  defp message(%{__exception__: true} = e), do: Exception.message(e)
  defp message(reason), do: inspect(reason)
end
