defmodule Kelix.DB.PoolTest do
  @moduledoc """
  What `Kelix.DB.Pool` adds to the link it took over from `auth_db`: a pool per
  module under a name of its own, and the `[database]` defaults a module block
  inherits. The negotiation itself is proven where it has always been, through
  `Kelix.Mod.AuthDb.Pool` (`auth_db_pool_test.exs`, unchanged by the extraction).
  """
  use ExUnit.Case, async: false

  alias Kelix.DB.Pool

  # The incident sink for the HIGH-04 SQL test below.
  defmodule Sink do
    def take(incident), do: send(:db_pool_security_test, {:incident, incident})
  end

  @block %{
    "host" => "db.example.com",
    "database" => "silo",
    "username" => "silo",
    "password" => "s3cret"
  }

  describe "with_defaults/2 — [database] under a module block" do
    test "each key the block does not set comes from [database]" do
      defaults = %{
        "driver" => "postgres",
        "host" => "db.shared",
        "ssl_verify" => false,
        "ssl_ca_cert_file" => "/ca.pem"
      }

      merged = Pool.with_defaults(Map.delete(@block, "host"), defaults)

      assert merged["driver"] == "postgres"
      assert merged["host"] == "db.shared"
      assert merged["ssl_verify"] == false
      assert merged["ssl_ca_cert_file"] == "/ca.pem"
    end

    test "the block wins, key by key" do
      merged = Pool.with_defaults(@block, %{"host" => "db.shared", "port" => 6543})

      assert merged["host"] == "db.example.com"
      assert merged["port"] == 6543
    end

    test "nothing but where and how is inherited" do
      merged = Pool.with_defaults(%{}, %{"username" => "root", "pool_size" => 50, "host" => "h"})
      assert merged == %{"host" => "h"}
    end

    test "a config.toml with no [database] leaves the block as it is" do
      assert Pool.with_defaults(@block) == @block
    end
  end

  describe "one pool per module" do
    test "child_spec/2 is keyed on the pool's name, so two modules' pools coexist" do
      a = Pool.child_spec(@block, name: Kelix.Mod.AuthDb.Conn, label: "auth_db")
      b = Pool.child_spec(@block, name: Kelix.Mod.Silo.Conn, label: "silo")

      assert a.id == Kelix.Mod.AuthDb.Conn
      assert b.id == Kelix.Mod.Silo.Conn
      assert {Pool, :start_link, [@block, opts]} = b.start
      assert opts[:name] == Kelix.Mod.Silo.Conn
    end

    test "describe/3 reads the descriptor published under the module's own key" do
      key = Kelix.DB.PoolTest.Silo
      on_exit(fn -> Application.delete_env(:kelixip, key) end)

      assert %{state: :down, error: "the silo module is not loaded"} =
               Pool.describe(key, Kelix.Mod.Silo.Conn, "silo")

      Application.put_env(:kelixip, key, Pool.descriptor(@block, :tls_verified))
      view = Pool.describe(key, Kelix.Mod.Silo.Conn, "silo")

      assert view.state == :down
      assert view.error =~ "not running"
      assert view.database == "silo"
      assert view.tls == true
      refute Map.has_key?(view, :table)
    end

    test "negotiate/2 is the same decision whatever the module" do
      tls_less = fn _config, opts ->
        if Keyword.has_key?(opts, :ssl),
          do: {:error, :server_does_not_support_ssl},
          else: :ok
      end

      insecure = Map.put(@block, "allow_insecure_db_connection", true)

      assert {:cleartext_fallback, []} = Pool.negotiate(insecure, probe: tls_less, label: "silo")
      assert {:tls_verified, _} = Pool.negotiate(@block, probe: tls_less, label: "silo")
    end

    # HIGH-04: a TLS failure that is not the server's explicit refusal is what
    # a man in the middle stripping TLS looks like — the link stays TLS and the
    # refusal is one incident. The configured host is a name here, so the line
    # carries no src: an incident never writes a hostname where an address goes.
    test "a TLS failure that is not an explicit server refusal is one incident" do
      prev = Application.get_env(:elixip2, :security_sink)
      Process.register(self(), :db_pool_security_test)
      Application.put_env(:elixip2, :security_sink, {Sink, :take})

      on_exit(fn ->
        if prev,
          do: Application.put_env(:elixip2, :security_sink, prev),
          else: Application.delete_env(:elixip2, :security_sink)
      end)

      bad_cert = fn _config, _opts -> {:error, {:tls_alert, {:unknown_ca, ~c"Unknown CA"}}} end

      assert {:tls_verified, _} = Pool.negotiate(@block, probe: bad_cert, label: "silo")

      assert_received {:incident,
                       %Elixip.Security.Incident{
                         type: :transport_error,
                         src: nil,
                         proto: "SQL",
                         realm: "silo",
                         reason: :tls_verify
                       }}

      refute_received {:incident, _}
    end
  end

  describe "[database] in config.toml" do
    test "is optional, and empty by default" do
      assert {:ok, cfg} = Kelix.Config.parse("")
      assert cfg.database == %{}
    end

    test "is held as the block's own keys" do
      toml = """
      [database]
      driver = "postgres"
      host = "db.example.net"
      port = 5433
      ssl_ca_cert_file = "/etc/pki/db-ca.pem"
      connect_timeout_ms = 3000
      """

      assert {:ok, cfg} = Kelix.Config.parse(toml)

      assert cfg.database == %{
               "driver" => "postgres",
               "host" => "db.example.net",
               "port" => 5433,
               "ssl_ca_cert_file" => "/etc/pki/db-ca.pem",
               "connect_timeout_ms" => 3000
             }
    end

    test "refuses an account: each module connects with its own" do
      assert {:error, reason} = Kelix.Config.parse("[database]\nusername = \"root\"\n")
      assert reason =~ "username"
      assert reason =~ "account of its own"
    end

    test "refuses what it does not know, and a mistyped value" do
      assert {:error, reason} = Kelix.Config.parse("[database]\npool_size = 8\n")
      assert reason =~ "unknown key(s): pool_size"

      assert {:error, reason} = Kelix.Config.parse("[database]\ndriver = \"oracle\"\n")
      assert reason =~ "mysql|postgres"

      assert {:error, _} = Kelix.Config.parse("[database]\nssl = \"yes\"\n")
      assert {:error, _} = Kelix.Config.parse("[database]\nssl_verify = \"yes\"\n")
    end
  end

  describe "real TLS handshakes with the drivers' SSL options" do
    @describetag :needs_pki

    @loopback {127, 0, 0, 1}
    @loopback_v6 {0, 0, 0, 0, 0, 0, 0, 1}

    setup do
      {:ok, pki: Elixip.Test.PKI.paths()}
    end

    # MyXQL.Client and Postgrex.Protocol have the same default_ssl_opts/0 in the
    # locked versions, then Keyword.merge/2 our list over it. Reproduce that merge
    # exactly and give the result directly to OTP; no SQL server is needed to prove
    # chain and hostname validation before either driver sends credentials.
    defp negotiated_ssl(config, verdict \\ :tls_verified) do
      assert {^verdict, opts} =
               Pool.negotiate(config, probe: fn _config, _opts -> :ok end)

      defaults = [
        verify: :verify_peer,
        customize_hostname_check: [
          match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
        ]
      ]

      merged = Keyword.merge(defaults, Keyword.fetch!(opts, :ssl))
      merged ++ [versions: [:"tlsv1.2"], timeout: 3_000]
    end

    defp tls_server(cert, key, ip) do
      {:ok, listener} =
        :ssl.listen(0, [
          :binary,
          {:active, false},
          {:reuseaddr, true},
          {:ip, ip},
          {:certfile, cert},
          {:keyfile, key},
          {:versions, [:"tlsv1.2"]}
        ])

      {:ok, {_ip, port}} = :ssl.sockname(listener)
      test = self()

      spawn(fn ->
        result =
          with {:ok, transport} <- :ssl.transport_accept(listener, 3_000),
               do: :ssl.handshake(transport, 3_000)

        send(test, {:sql_server_handshake, result})
        Process.sleep(5_000)
      end)

      on_exit(fn -> :ssl.close(listener) end)
      port
    end

    defp connect(ip, port, ssl_opts) do
      {timeout, opts} = Keyword.pop(ssl_opts, :timeout, 3_000)
      :ssl.connect(ip, port, opts, timeout)
    end

    test "both SQL drivers accept the right private CA and DNS SAN", %{pki: pki} do
      for driver <- ["mysql", "postgres"] do
        config =
          @block
          |> Map.put("driver", driver)
          |> Map.put("host", "proxy.example.com")
          |> Map.put("ssl_ca_cert_file", pki.ca)

        port = tls_server(pki.server_cert, pki.server_key, @loopback)
        result = connect(@loopback, port, negotiated_ssl(config))
        assert {:ok, socket} = result
        assert_receive {:sql_server_handshake, {:ok, _socket}}, 3_000
        :ssl.close(socket)
      end
    end

    test "both SQL drivers refuse a valid chain with the wrong DNS SAN", %{pki: pki} do
      for driver <- ["mysql", "postgres"] do
        config =
          @block
          |> Map.put("driver", driver)
          |> Map.put("host", "proxy.example.com")
          |> Map.put("ssl_ca_cert_file", pki.ca)

        port = tls_server(pki.wrong_name_cert, pki.wrong_name_key, @loopback)

        # Same cross-release alert variance as the IP test below: only the
        # refusal and the hostname_check_failed reason are pinned.
        assert {:error, {:tls_alert, {_alert, why}}} =
                 connect(@loopback, port, negotiated_ssl(config))

        assert to_string(why) =~ "hostname_check_failed"
        assert_receive {:sql_server_handshake, {:error, _reason}}, 3_000
      end
    end

    test "the default public bundle refuses a private CA", %{pki: pki} do
      config = Map.put(@block, "host", "proxy.example.com")
      port = tls_server(pki.server_cert, pki.server_key, @loopback)
      opts = negotiated_ssl(config)
      assert opts[:cacerts] == :certifi.cacerts()

      assert {:error, {:tls_alert, {alert, why}}} =
               connect(@loopback, port, opts)

      assert alert == :unknown_ca
      assert to_string(why) =~ "Unknown CA"
      assert_receive {:sql_server_handshake, {:error, _reason}}, 3_000
    end

    test "IPv4 and IPv6 use an explicit iPAddress SAN check with SNI disabled", %{pki: pki} do
      for ip <- [@loopback, @loopback_v6] do
        host = ip |> Tuple.to_list() |> Enum.join(".")
        host = if ip == @loopback_v6, do: "::1", else: host
        config = @block |> Map.put("host", host) |> Map.put("ssl_ca_cert_file", pki.ca)
        opts = negotiated_ssl(config)
        assert opts[:server_name_indication] == :disable
        assert {verify_fun, nil} = opts[:verify_fun]
        assert is_function(verify_fun, 4)

        port = tls_server(pki.server_cert, pki.server_key, ip)
        result = connect(ip, port, opts)
        assert {:ok, socket} = result
        assert_receive {:sql_server_handshake, {:ok, _socket}}, 3_000
        :ssl.close(socket)
      end
    end

    test "the IP callback refuses a certificate without the requested iPAddress SAN", %{pki: pki} do
      config =
        @block
        |> Map.put("host", "127.0.0.1")
        |> Map.put("ssl_ca_cert_file", pki.ca)

      port = tls_server(pki.wrong_name_cert, pki.wrong_name_key, @loopback)

      # The fatal alert wrapping a hostname mismatch varies across OTP releases
      # (:handshake_failure on 26, :bad_certificate on 27); what must hold on
      # every release is the refusal and the hostname_check_failed reason.
      assert {:error, {:tls_alert, {_alert, why}}} =
               connect(@loopback, port, negotiated_ssl(config))

      assert to_string(why) =~ "hostname_check_failed"
      assert_receive {:sql_server_handshake, {:error, _reason}}, 3_000
    end

    test "ssl_verify = false remains an explicit working opt-out", %{pki: pki} do
      config =
        @block
        |> Map.put("host", "proxy.example.com")
        |> Map.put("ssl_verify", false)

      port = tls_server(pki.other_cert, pki.other_key, @loopback)
      result = connect(@loopback, port, negotiated_ssl(config, :tls_unverified))
      assert {:ok, socket} = result
      assert_receive {:sql_server_handshake, {:ok, _socket}}, 3_000
      :ssl.close(socket)
    end
  end
end
