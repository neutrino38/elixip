defmodule SIP.Test.TLSOutboundVerify do
  @moduledoc """
  Outbound TLS/WSS verifies the peer chain and its typed reference identity by
  default. Only an explicit `false` opts out; DNS and IP identities stay distinct
  after resolution.

  Not `async`: the keys under test are node-wide application env.
  """
  use ExUnit.Case, async: false

  alias SIP.Transport.ImplHelpers

  @certs Path.expand("../certs", __DIR__)
  @loopback {127, 0, 0, 1}
  @loopback_v6 {0, 0, 0, 0, 0, 0, 0, 1}

  setup do
    previous = [
      verify: Application.fetch_env(:elixip2, :tls_verify),
      ca: Application.fetch_env(:elixip2, :tls_cacertfile)
    ]

    on_exit(fn ->
      restore(:tls_verify, previous[:verify])
      restore(:tls_cacertfile, previous[:ca])
    end)

    :ok
  end

  defp restore(key, {:ok, value}), do: Application.put_env(:elixip2, key, value)
  defp restore(key, :error), do: Application.delete_env(:elixip2, key)

  describe "what the leg asks :ssl for" do
    test "the default checks the chain and the DNS identity, even after DNS resolution" do
      Application.delete_env(:elixip2, :tls_verify)
      Application.delete_env(:elixip2, :tls_cacertfile)

      opts =
        ImplHelpers.peer_verification_options(%{
          destdomain: {:dns, "proxy.example.com"},
          destip: @loopback
        })

      assert opts[:verify] == true
      assert opts[:server_name] == "proxy.example.com"
      refute Keyword.has_key?(opts, :authorities)
    end

    test "a legacy binary domain keeps the same DNS semantics for direct callers" do
      Application.put_env(:elixip2, :tls_verify, true)

      opts =
        ImplHelpers.peer_verification_options(%{
          destdomain: "proxy.example.com",
          destip: @loopback
        })

      assert opts[:server_name] == "proxy.example.com"
    end

    test "only literal false opts out" do
      Application.put_env(:elixip2, :tls_verify, false)

      assert ImplHelpers.peer_verification_options(%{destdomain: {:dns, "proxy.example.com"}}) ==
               [verify: false]

      assert ImplHelpers.connect_failure_hint() == ""
    end

    test "invalid values fail closed instead of becoming verify_none" do
      for invalid <- [nil, :yes, "false", 0] do
        Application.put_env(:elixip2, :tls_verify, invalid)

        assert_raise ArgumentError, ~r/tls_verify must be true or false/, fn ->
          ImplHelpers.peer_verification_options(%{destdomain: {:dns, "proxy.example.com"}})
        end

        assert_raise ArgumentError, ~r/tls_verify must be true or false/, fn ->
          ImplHelpers.connect_failure_hint()
        end
      end
    end

    test "an IP identity has no SNI and must match the destination" do
      Application.delete_env(:elixip2, :tls_verify)

      opts =
        ImplHelpers.peer_verification_options(%{
          destdomain: {:ip, @loopback},
          destip: @loopback
        })

      assert opts[:verify] == true
      refute Keyword.has_key?(opts, :server_name)

      assert_raise ArgumentError, ~r/does not match destination/, fn ->
        ImplHelpers.peer_verification_options(%{
          destdomain: {:ip, {127, 0, 0, 2}},
          destip: @loopback
        })
      end
    end

    test "a configured authority is readable and exclusive" do
      Application.put_env(:elixip2, :tls_verify, true)
      ca = Path.join(@certs, "certificate.pem")
      Application.put_env(:elixip2, :tls_cacertfile, ca)

      opts =
        ImplHelpers.peer_verification_options(%{
          destdomain: {:dns, "proxy.example.com"},
          destip: @loopback
        })

      assert opts[:authorities] == [path: ca]
      refute Keyword.has_key?(opts, :cacerts)
    end

    test "an invalid authority never falls back to the public bundle" do
      Application.put_env(:elixip2, :tls_verify, true)

      for invalid <- ["/no/such/ca.pem", "", nil, 123] do
        Application.put_env(:elixip2, :tls_cacertfile, invalid)

        assert_raise ArgumentError, fn ->
          ImplHelpers.peer_verification_options(%{
            destdomain: {:dns, "proxy.example.com"},
            destip: @loopback
          })
        end
      end
    end
  end

  # A real server whose acceptor outlives the handshake and reports the server's
  # own verdict. This prevents a closed socket from looking like a certificate
  # rejection for the wrong reason.
  defp tls_server(
         cert \\ Path.join(@certs, "certificate.pem"),
         key \\ Path.join(@certs, "private_key.pem"),
         ip \\ @loopback
       ) do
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

      send(test, {:server_handshake, result})
      Process.sleep(5_000)
    end)

    on_exit(fn -> :ssl.close(listener) end)
    port
  end

  defp connect(port, identity, ip \\ @loopback) do
    opts =
      [versions: [:"tlsv1.2"], timeout: 3_000] ++
        ImplHelpers.peer_verification_options(%{destdomain: identity, destip: ip})

    Socket.SSL.connect(ip, port, opts)
  end

  defp close_client({:ok, socket}), do: Socket.close(socket)
  defp close_client(_error), do: :ok

  describe "against the repository's self-signed certificate" do
    test "the default refuses it" do
      SIP.Test.SecuritySink.install()
      Application.delete_env(:elixip2, :tls_verify)
      Application.delete_env(:elixip2, :tls_cacertfile)
      port = tls_server()

      assert {:error, :cnxerror} =
               GenServer.start(
                 SIP.Transport.TLS,
                 {@loopback, port, {:dns, "unit.test"}}
               )

      assert_receive {:server_handshake, {:error, _reason}}, 3_000

      # HIGH-04: the refusal of an unverifiable certificate is what a MITM or
      # a hijacked destination looks like from here, and it is an incident.
      assert_receive {:incident, incident}, 1_000
      assert incident.type == :transport_error
      assert incident.reason == :tls_verify
      assert incident.proto == "TLS"
      assert incident.src == @loopback
      assert incident.port == port
    end

    test "the explicit opt-out accepts it" do
      Application.put_env(:elixip2, :tls_verify, false)
      Application.delete_env(:elixip2, :tls_cacertfile)
      port = tls_server()

      assert {:ok, pid} =
               GenServer.start(
                 SIP.Transport.TLS,
                 {@loopback, port, {:dns, "unit.test"}}
               )

      assert_receive {:server_handshake, {:ok, _socket}}, 3_000
      GenServer.stop(pid)
    end
  end

  describe "real certificate and hostname verification" do
    @describetag :needs_pki

    setup do
      {:ok, pki: Elixip.Test.PKI.paths()}
    end

    test "a certificate signed by the configured CA and with the right DNS SAN is accepted", %{
      pki: pki
    } do
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
      port = tls_server(pki.server_cert, pki.server_key)

      result = connect(port, {:dns, "proxy.example.com"})
      assert {:ok, _socket} = result
      assert_receive {:server_handshake, {:ok, _socket}}, 3_000
      close_client(result)
    end

    test "a valid chain with the wrong DNS SAN is refused for the hostname", %{pki: pki} do
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
      port = tls_server(pki.wrong_name_cert, pki.wrong_name_key)

      # Same cross-release alert variance as the IP case below: the refusal and
      # its hostname_check_failed reason are what the test pins down.
      assert {:error, {:tls_alert, {_alert, why}}} =
               connect(port, {:dns, "proxy.example.com"})

      assert to_string(why) =~ "hostname_check_failed"
      assert_receive {:server_handshake, {:error, _reason}}, 3_000
    end

    test "the transport reports a refused hostname as an incident", %{pki: pki} do
      SIP.Test.SecuritySink.install()
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
      port = tls_server(pki.wrong_name_cert, pki.wrong_name_key)

      assert {:error, :cnxerror} =
               GenServer.start(
                 SIP.Transport.TLS,
                 {@loopback, port, {:dns, "proxy.example.com"}}
               )

      assert_receive {:server_handshake, {:error, _reason}}, 3_000

      # HIGH-04: same refusal one layer up — through the transport's own
      # connect, the incident is what makes it visible in security.log.
      assert_receive {:incident, incident}, 1_000
      assert incident.type == :transport_error
      assert incident.reason == :tls_verify
      assert incident.proto == "TLS"
      assert incident.src == @loopback
      assert incident.port == port
    end

    test "another CA is refused and no public bundle is unioned with the private CA", %{pki: pki} do
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)

      opts =
        ImplHelpers.peer_verification_options(%{
          destdomain: {:dns, "proxy.example.com"},
          destip: @loopback
        })

      refute Keyword.has_key?(opts, :cacerts)
      port = tls_server(pki.other_cert, pki.other_key)

      assert {:error, {:tls_alert, {alert, why}}} =
               connect(port, {:dns, "proxy.example.com"})

      assert alert == :unknown_ca
      assert to_string(why) =~ "Unknown CA"
      assert_receive {:server_handshake, {:error, _reason}}, 3_000
    end

    test "the explicit opt-out accepts the wrong hostname that the default refused", %{pki: pki} do
      Application.put_env(:elixip2, :tls_verify, false)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
      port = tls_server(pki.wrong_name_cert, pki.wrong_name_key)

      result = connect(port, {:dns, "proxy.example.com"})
      assert {:ok, _socket} = result
      assert_receive {:server_handshake, {:ok, _socket}}, 3_000
      close_client(result)
    end

    test "IPv4 and IPv6 literals verify their iPAddress SANs without SNI", %{pki: pki} do
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)

      for ip <- [@loopback, @loopback_v6] do
        port = tls_server(pki.server_cert, pki.server_key, ip)
        result = connect(port, {:ip, ip}, ip)
        assert {:ok, _socket} = result
        assert_receive {:server_handshake, {:ok, _socket}}, 3_000
        close_client(result)
      end
    end

    test "an IP certificate with no matching iPAddress SAN is refused", %{pki: pki} do
      Application.delete_env(:elixip2, :tls_verify)
      Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
      port = tls_server(pki.wrong_name_cert, pki.wrong_name_key)

      # The fatal alert wrapping a hostname mismatch varies across OTP releases
      # (:handshake_failure on 26, :bad_certificate on 27); what must hold on
      # every release is the refusal and the hostname_check_failed reason.
      assert {:error, {:tls_alert, {_alert, why}}} = connect(port, {:ip, @loopback})

      assert to_string(why) =~ "hostname_check_failed"
      assert_receive {:server_handshake, {:error, _reason}}, 3_000
    end
  end

  describe "the client certificate, against a server that demands one" do
    setup do
      previous = [
        cert: Application.fetch_env(:elixip2, :tls_certfile),
        key: Application.fetch_env(:elixip2, :tls_keyfile)
      ]

      # This describe tests presentation of the CLIENT certificate. The server's
      # own repository certificate is self-signed, so server verification is an
      # explicit opt-out here rather than a suite-wide insecure default.
      Application.put_env(:elixip2, :tls_verify, false)
      Application.delete_env(:elixip2, :tls_cacertfile)

      on_exit(fn ->
        restore(:tls_certfile, previous[:cert])
        restore(:tls_keyfile, previous[:key])
      end)

      :ok
    end

    defp mtls_server() do
      {:ok, listener} =
        :ssl.listen(0, [
          :binary,
          {:active, false},
          {:reuseaddr, true},
          {:ip, @loopback},
          {:certfile, Path.join(@certs, "certificate.pem")},
          {:keyfile, Path.join(@certs, "private_key.pem")},
          {:cacertfile, Path.join(@certs, "certificate.pem")},
          {:verify, :verify_peer},
          {:verify_fun, {fn _cert, _event, state -> {:valid, state} end, nil}},
          {:fail_if_no_peer_cert, true},
          {:versions, [:"tlsv1.2"]}
        ])

      {:ok, {_ip, port}} = :ssl.sockname(listener)
      test = self()

      spawn(fn ->
        with {:ok, transport} <- :ssl.transport_accept(listener, 3_000) do
          send(test, {:server_handshake, :ssl.handshake(transport, 3_000)})
        end

        Process.sleep(5_000)
      end)

      on_exit(fn -> :ssl.close(listener) end)
      port
    end

    test "configured, it is presented" do
      Application.put_env(:elixip2, :tls_certfile, Path.join(@certs, "certificate.pem"))
      Application.put_env(:elixip2, :tls_keyfile, Path.join(@certs, "private_key.pem"))
      port = mtls_server()

      assert {:ok, pid} =
               GenServer.start(
                 SIP.Transport.TLS,
                 {@loopback, port, {:dns, "unit.test"}}
               )

      assert_receive {:server_handshake, {:ok, _socket}}, 5_000
      GenServer.stop(pid)
    end

    test "absent, the server refuses the connection" do
      Application.delete_env(:elixip2, :tls_certfile)
      Application.delete_env(:elixip2, :tls_keyfile)
      port = mtls_server()

      _ =
        GenServer.start(
          SIP.Transport.TLS,
          {@loopback, port, {:dns, "unit.test"}}
        )

      assert_receive {:server_handshake, {:error, {:tls_alert, {:handshake_failure, why}}}},
                     5_000

      assert to_string(why) =~ "no_client_certificate_provided"
    end
  end
end
