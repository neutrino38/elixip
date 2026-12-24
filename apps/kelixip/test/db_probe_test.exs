defmodule Kelix.DB.ProbeTest do
  @moduledoc """
  Exercise the real synchronous MyXQL/Postgrex probes against small protocol
  peers. These are not mocks of Pool.probe/2: Pool.negotiate/2 performs its
  normal driver handshake and decides whether a cleartext probe is allowed.
  """
  use ExUnit.Case, async: false

  alias Kelix.DB.Pool
  import MyXQL.Protocol.Records, only: [err_packet: 0]

  @loopback {127, 0, 0, 1}
  @block %{
    "database" => "silo",
    "username" => "silo",
    "password" => "secret",
    "connect_timeout_ms" => 1_000
  }

  setup_all do
    {:ok, _} = Application.ensure_all_started(:myxql)
    {:ok, _} = Application.ensure_all_started(:postgrex)
    :ok
  end

  # ── generic loopback server ────────────────────────────────────────────────

  defp start_server(kind, handler) do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        {:active, false},
        {:reuseaddr, true},
        {:ip, @loopback}
      ])

    {:ok, {_ip, port}} = :inet.sockname(listener)
    test = self()

    server =
      spawn(fn -> accept_loop(kind, listener, test, handler, 0) end)

    on_exit(fn ->
      :gen_tcp.close(listener)
      if Process.alive?(server), do: Process.exit(server, :kill)
    end)

    {port, server}
  end

  defp accept_loop(kind, listener, test, handler, count) do
    case :gen_tcp.accept(listener, 100) do
      {:ok, socket} ->
        count = count + 1
        send(test, {kind, :accepted, count})

        if is_function(handler, 3) do
          handler.(socket, count, test)
        else
          handler.(socket, count)
        end

        accept_loop(kind, listener, test, handler, count)

      {:error, :timeout} ->
        accept_loop(kind, listener, test, handler, count)

      {:error, _closed} ->
        :ok
    end
  end

  defp recv_exact(socket, length, mod \\ :gen_tcp) do
    recv_exact_loop(socket, length, mod, <<>>)
  end

  defp recv_exact_loop(_socket, length, _mod, acc) when byte_size(acc) == length,
    do: {:ok, acc}

  defp recv_exact_loop(socket, length, mod, acc) do
    case mod.recv(socket, length - byte_size(acc), 2_000) do
      {:ok, data} -> recv_exact_loop(socket, length, mod, acc <> data)
      error -> error
    end
  end

  defp close(socket, mod \\ :gen_tcp), do: mod.close(socket)

  # ── PostgreSQL wire format ──────────────────────────────────────────────────

  defp pg_ssl_request(socket, answer) do
    assert {:ok, <<8::32, 80_877_103::32>>} = recv_exact(socket, 8)
    :ok = :gen_tcp.send(socket, answer)
  end

  defp pg_read_startup(socket, mod \\ :gen_tcp) do
    with {:ok, <<length::32>>} <- recv_exact(socket, 4, mod),
         {:ok, _body} <- recv_exact(socket, length - 4, mod) do
      :ok
    end
  end

  defp pg_recv_message(socket, mod) do
    with {:ok, <<type, length::32>>} <- recv_exact(socket, 5, mod),
         {:ok, body} <- recv_exact(socket, length - 4, mod) do
      {:ok, type, body}
    end
  end

  defp pg_error(socket, mod \\ :gen_tcp) do
    fields = <<"S", "FATAL\0", "C", "28P01\0", "M", "fake authentication failure\0", 0>>
    packet = <<?E, byte_size(fields) + 4::32, fields::binary>>
    mod.send(socket, packet)
  end

  defp pg_refuse_then_error(socket, count) do
    if count == 1 do
      pg_ssl_request(socket, "N")
      close(socket)
    else
      assert :ok = pg_read_startup(socket)
      assert :ok = pg_error(socket)
      close(socket)
    end
  end

  defp pg_tls_error(socket, cert, key) do
    pg_ssl_request(socket, "S")

    case :ssl.handshake(socket, [
           {:certfile, cert},
           {:keyfile, key},
           {:versions, [:"tlsv1.2"]}
         ]) do
      {:ok, tls} ->
        assert :ok = pg_read_startup(tls, :ssl)
        assert :ok = pg_error(tls, :ssl)
        close(tls, :ssl)

      {:error, _reason} ->
        close(socket)
    end
  end

  defp pg_tls_success(socket, cert, key, test) do
    pg_ssl_request(socket, "S")

    case :ssl.handshake(socket, [
           {:certfile, cert},
           {:keyfile, key},
           {:versions, [:"tlsv1.2"]}
         ]) do
      {:ok, tls} ->
        assert :ok = pg_read_startup(tls, :ssl)

        :ok =
          :ssl.send(tls, [
            <<?R, 8::32, 0::32>>,
            <<?S, 24::32, "server_version\0", "14.0\0">>,
            <<?K, 12::32, 123::32, 456::32>>,
            <<?Z, 5::32, ?I>>
          ])

        # A fresh endpoint bootstraps its type cache after ReadyForQuery.
        # Require that query and its answer before accepting the probe as a
        # success; a retained-TLS verdict alone cannot prove this path.
        assert {:ok, ?Q, query} = pg_recv_message(tls, :ssl)
        assert query =~ "pg_type"
        send(test, {:pg_tls_success, :bootstrap_query})

        :ok =
          :ssl.send(tls, [
            <<?C, 13::32, "SELECT 0\0">>,
            <<?Z, 5::32, ?I>>
          ])

        assert {:ok, ?X, <<>>} = pg_recv_message(tls, :ssl)
        send(test, {:pg_tls_success, :terminated})
        close(tls, :ssl)

      {:error, _reason} ->
        close(socket)
    end
  end

  defp pg_config(port, driver \\ "postgres") do
    @block
    |> Map.put("driver", driver)
    |> Map.put("host", "localhost")
    |> Map.put("port", port)
  end

  describe "real Postgrex probe" do
    test "an explicit TLS refusal falls back only with the insecure flag" do
      {port, _server} = start_server(:pg_probe, &pg_refuse_then_error/2)
      config = pg_config(port)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:pg_probe, :accepted, 1}, 1_000
      refute_receive {:pg_probe, :accepted, 2}, 200

      {port, _server} = start_server(:pg_fallback, &pg_refuse_then_error/2)

      config =
        port
        |> pg_config()
        |> Map.put("allow_insecure_db_connection", true)

      assert {:cleartext_fallback, []} = Pool.negotiate(config)
      assert_receive {:pg_fallback, :accepted, 1}, 1_000
      assert_receive {:pg_fallback, :accepted, 2}, 1_000
    end

    @tag :needs_pki
    test "a certificate hostname failure never makes a cleartext probe" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:pg_bad_name, fn socket, _count ->
          pg_tls_error(socket, pki.wrong_name_cert, pki.wrong_name_key)
        end)

      config =
        port
        |> pg_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)
        |> Map.put("allow_insecure_db_connection", true)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:pg_bad_name, :accepted, 1}, 1_000
      refute_receive {:pg_bad_name, :accepted, 2}, 300
    end

    @tag :needs_pki
    test "a trusted TLS transport is used by the real Postgrex probe" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:pg_tls_ok, fn socket, _count ->
          pg_tls_error(socket, pki.server_cert, pki.server_key)
        end)

      config =
        port
        |> pg_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:pg_tls_ok, :accepted, 1}, 1_000
      refute_receive {:pg_tls_ok, :accepted, 2}, 200
    end

    @tag :needs_pki
    test "a successful Postgrex probe cleans up without a cancel connection" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:pg_tls_success, fn socket, _count, test ->
          pg_tls_success(socket, pki.server_cert, pki.server_key, test)
        end)

      config =
        port
        |> pg_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:pg_tls_success, :accepted, 1}, 1_000
      assert_receive {:pg_tls_success, :bootstrap_query}, 2_000
      assert_receive {:pg_tls_success, :terminated}, 2_000
      refute_receive {:pg_tls_success, :accepted, 2}, 300
    end
  end

  # ── MySQL wire format ──────────────────────────────────────────────────────

  defp mysql_packet(payload, sequence) do
    <<byte_size(payload)::little-24, sequence::8, payload::binary>>
  end

  defp mysql_recv_packet(socket, mod \\ :gen_tcp) do
    with {:ok, <<length::little-24, sequence::8>>} <- recv_exact(socket, 4, mod),
         {:ok, payload} <- recv_exact(socket, length, mod) do
      {:ok, sequence, payload}
    end
  end

  defp mysql_initial_packet(ssl?) do
    names = [
      :client_protocol_41,
      :client_secure_connection,
      :client_plugin_auth,
      :client_transactions,
      :client_multi_results,
      :client_multi_statements
    ]

    names = if ssl?, do: [:client_ssl | names], else: names
    capabilities = MyXQL.Protocol.Flags.put_capability_flags(0, names)
    <<low::little-16, high::little-16>> = <<capabilities::little-32>>

    payload =
      <<10, "8.0.fake\0", 1::little-32, "12345678", 0, low::little-16, 45, 2::little-16,
        high::little-16, 21, 0::80, "123456789012\0", "mysql_native_password\0">>

    mysql_packet(payload, 0)
  end

  defp mysql_error(socket, sequence, mod \\ :gen_tcp) do
    payload = <<255, 1045::little-16, "#", "28000", "fake authentication failure">>
    mod.send(socket, mysql_packet(payload, sequence))
  end

  defp mysql_ok(socket, sequence, mod) do
    payload = <<0, 0, 0, 2::little-16, 0::little-16>>
    mod.send(socket, mysql_packet(payload, sequence))
  end

  defp mysql_refuse_then_error(socket, count) do
    :ok = :gen_tcp.send(socket, mysql_initial_packet(false))

    if count > 1 do
      assert {:ok, 1, _response} = mysql_recv_packet(socket)
      assert :ok = mysql_error(socket, 2)
    end

    close(socket)
  end

  defp mysql_tls(socket, cert, key, result) do
    :ok = :gen_tcp.send(socket, mysql_initial_packet(true))
    assert {:ok, 1, _ssl_request} = mysql_recv_packet(socket)

    case :ssl.handshake(socket, [
           {:certfile, cert},
           {:keyfile, key},
           {:versions, [:"tlsv1.2"]}
         ]) do
      {:ok, tls} ->
        assert {:ok, 2, _response} = mysql_recv_packet(tls, :ssl)

        case result do
          :ok -> assert :ok = mysql_ok(tls, 3, :ssl)
          :error -> assert :ok = mysql_error(tls, 3, :ssl)
        end

        close(tls, :ssl)

      {:error, _reason} ->
        close(socket)
    end
  end

  defp mysql_config(port) do
    @block
    |> Map.put("driver", "mysql")
    |> Map.put("host", "localhost")
    |> Map.put("port", port)
  end

  defp mysql_direct_opts(port, pki) do
    config =
      port
      |> mysql_config()
      |> Map.put("ssl_ca_cert_file", pki.ca)

    assert {:tls_verified, transport_opts} =
             Pool.negotiate(config, probe: fn _config, _opts -> :ok end)

    [
      hostname: "localhost",
      port: port,
      database: "silo",
      username: "silo",
      password: "secret",
      connect_timeout: 1_000
    ] ++ transport_opts
  end

  describe "real MyXQL probe" do
    test "an explicit TLS refusal falls back only with the insecure flag" do
      {port, _server} = start_server(:mysql_probe, &mysql_refuse_then_error/2)
      assert {:tls_verified, _tls} = Pool.negotiate(mysql_config(port))
      assert_receive {:mysql_probe, :accepted, 1}, 1_000
      refute_receive {:mysql_probe, :accepted, 2}, 200

      {port, _server} = start_server(:mysql_fallback, &mysql_refuse_then_error/2)

      config =
        port
        |> mysql_config()
        |> Map.put("allow_insecure_db_connection", true)

      assert {:cleartext_fallback, []} = Pool.negotiate(config)
      assert_receive {:mysql_fallback, :accepted, 1}, 1_000
      assert_receive {:mysql_fallback, :accepted, 2}, 1_000
    end

    @tag :needs_pki
    test "a certificate hostname failure never makes a cleartext probe" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:mysql_bad_name, fn socket, _count ->
          mysql_tls(socket, pki.wrong_name_cert, pki.wrong_name_key, :error)
        end)

      config =
        port
        |> mysql_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)
        |> Map.put("allow_insecure_db_connection", true)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:mysql_bad_name, :accepted, 1}, 1_000
      refute_receive {:mysql_bad_name, :accepted, 2}, 300
    end

    @tag :needs_pki
    test "a trusted TLS transport and OK packet complete the real MyXQL probe" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:mysql_tls_ok, fn socket, _count ->
          mysql_tls(socket, pki.server_cert, pki.server_key, :ok)
        end)

      config =
        port
        |> mysql_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:mysql_tls_ok, :accepted, 1}, 1_000
      refute_receive {:mysql_tls_ok, :accepted, 2}, 200
    end

    @tag :needs_pki
    test "an ERR packet after TLS proves transport success, not a downgrade reason" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:mysql_tls_err, fn socket, _count ->
          mysql_tls(socket, pki.server_cert, pki.server_key, :error)
        end)

      config =
        port
        |> mysql_config()
        |> Map.put("ssl_ca_cert_file", pki.ca)
        |> Map.put("allow_insecure_db_connection", true)

      assert {:tls_verified, _tls} = Pool.negotiate(config)
      assert_receive {:mysql_tls_err, :accepted, 1}, 1_000
      refute_receive {:mysql_tls_err, :accepted, 2}, 200
    end
  end

  describe "MyXQL return shapes used by the probe" do
    @tag :needs_pki
    test "an OK packet returns a client that can be disconnected" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:mysql_direct_ok, fn socket, _count ->
          mysql_tls(socket, pki.server_cert, pki.server_key, :ok)
        end)

      assert {:ok, %MyXQL.Client{} = client} =
               port
               |> mysql_direct_opts(pki)
               |> MyXQL.Client.connect()

      assert :ok = MyXQL.Client.disconnect(client)
      assert_receive {:mysql_direct_ok, :accepted, 1}, 1_000
    end

    @tag :needs_pki
    test "an authentication ERR packet retains its driver error shape" do
      pki = Elixip.Test.PKI.paths()

      {port, _server} =
        start_server(:mysql_direct_err, fn socket, _count ->
          mysql_tls(socket, pki.server_cert, pki.server_key, :error)
        end)

      assert {:error, err_packet()} =
               port
               |> mysql_direct_opts(pki)
               |> MyXQL.Client.connect()

      assert_receive {:mysql_direct_err, :accepted, 1}, 1_000
    end
  end
end
