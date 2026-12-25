defmodule SIP.Test.TransportHandshakeTest do
  @moduledoc """
  Concurrent, bounded TLS handshakes and pre-auth connection slots.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias SIP.Transport.TLSListener

  @certs Path.expand("../certs", __DIR__)
  @tls_client_opts [
    :binary,
    {:active, false},
    {:verify, :verify_none},
    {:versions, [:"tlsv1.2"]}
  ]

  defp start_listener(opts) do
    listener_opts =
      [
        certfile: Path.join(@certs, "certificate.pem"),
        keyfile: Path.join(@certs, "private_key.pem")
      ] ++ opts

    {:ok, pid} = GenServer.start(TLSListener, {:all, 0, listener_opts})
    {:ok, _ip, port} = GenServer.call(pid, :getlocalipandport)

    on_exit(fn ->
      try do
        GenServer.stop(pid)
      catch
        :exit, _ -> :ok
      end
    end)

    {pid, port}
  end

  defp connect_tcp(port) do
    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, {:active, false}], 1_000)

    on_exit(fn -> :gen_tcp.close(socket) end)
    socket
  end

  defp connect_tls(port, timeout \\ 1_000) do
    :ssl.connect({127, 0, 0, 1}, port, @tls_client_opts, timeout)
  end

  defp count(pid), do: TLSListener.connection_count(pid)

  defp connection_pid(listener) do
    [{_, _, pid}] =
      listener
      |> :sys.get_state()
      |> Map.fetch!(:connections)
      |> Map.values()

    pid
  end

  defp handshake_in_progress?(pid) do
    case Process.info(pid, :current_stacktrace) do
      {:current_stacktrace, stacktrace} ->
        Enum.any?(stacktrace, fn
          {SIP.Transport.TLS, :handle_cast, _, _} -> true
          _ -> false
        end)

      _ ->
        false
    end
  end

  defp use_test_registrar do
    case SIP.Session.ConfigRegistry.start() do
      {:ok, _} -> :ok
      {:error, {:already_started, _}} -> :ok
    end

    :ok = SIP.Session.ConfigRegistry.set_registration_processing_module(TestRegistrar)
  end

  defp register_message do
    uniq = System.unique_integer([:positive])

    """
    REGISTER sip:example.com SIP/2.0\r
    Via: SIP/2.0/TLS 127.0.0.1:5061;branch=z9hG4bK#{uniq}\r
    From: <sip:testuser@example.com>;tag=#{uniq}\r
    To: <sip:testuser@example.com>\r
    Call-ID: tls-pending-#{uniq}@127.0.0.1\r
    CSeq: 1 REGISTER\r
    Contact: <sip:testuser@127.0.0.1:5061;transport=tls>\r
    Max-Forwards: 70\r
    Content-Length: 0\r
    \r
    """
  end

  test "a stalled ClientHello does not block another TLS handshake" do
    {listener, port} =
      start_listener(handshake_timeout: 400, preauth_timeout: 2_000)

    connect_tcp(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    assert {:ok, fast} = connect_tls(port)
    on_exit(fn -> :ssl.close(fast) end)
    assert until(fn -> count(listener) == 2 end, 1_000)

    # The stalled handshake reaches its own deadline and releases only its slot.
    assert until(fn -> count(listener) == 1 end, 2_000)

    :ssl.close(fast)
    assert until(fn -> count(listener) == 0 end, 1_000)
  end

  test "a pending handshake counts towards max_connections" do
    SIP.Test.SecuritySink.install()

    {listener, port} =
      start_listener(
        max_connections: 1,
        handshake_timeout: 1_500,
        preauth_timeout: 2_000
      )

    connect_tcp(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    # Early rejection closes the raw transport. A listener stuck behind the first
    # handshake would instead let this client time out.
    assert {:error, :closed} = connect_tls(port)
    assert count(listener) == 1

    # HIGH-03: the cap's refusal is an incident naming the peer it refused,
    # even before any TLS handshake ran on that connection.
    assert_receive {:incident, incident}, 1_000
    assert incident.type == :transport_error
    assert incident.reason == :max_connections
    assert incident.proto == "TLS"
    assert incident.src == {127, 0, 0, 1}
    assert is_integer(incident.port)
  end

  test "an established but unauthenticated TLS connection expires" do
    SIP.Test.SecuritySink.install()

    {listener, port} =
      start_listener(handshake_timeout: 500, preauth_timeout: 800)

    assert {:ok, socket} = connect_tls(port)
    on_exit(fn -> :ssl.close(socket) end)
    assert until(fn -> count(listener) == 1 end, 1_000)
    assert until(fn -> count(listener) == 0 end, 2_000)

    assert_receive {:incident, incident}, 1_000
    assert incident.type == :transport_error
    assert incident.reason == :preauth_timeout
    assert incident.proto == "TLS"
    assert incident.src == {127, 0, 0, 1}
  end

  test "listener calls do not wait for or route through a pending handshake" do
    use_test_registrar()

    {listener, port} =
      start_listener(handshake_timeout: 10_000, preauth_timeout: 12_000)

    test_pid = self()

    old_upperlayer =
      spawn(fn ->
        receive do
          {method, message} -> send(test_pid, {:old_upperlayer, method, message})
        after
          5_000 -> :ok
        end
      end)

    on_exit(fn -> Process.exit(old_upperlayer, :kill) end)
    :ok = GenServer.call(listener, {:setupperlayer, old_upperlayer})

    slow = connect_tcp(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    slow_pid = connection_pid(listener)
    assert until(fn -> handshake_in_progress?(slow_pid) end, 2_000)
    {:ok, {_, slow_port}} = :inet.sockname(slow)
    upperlayer = nil

    upperlayer_call =
      Task.async(fn ->
        GenServer.call(listener, {:setupperlayer, upperlayer}, 1_000)
      end)

    assert Task.await(upperlayer_call, 2_000) == :ok

    send_call =
      Task.async(fn ->
        GenServer.call(
          listener,
          {:sendmsg, "OPTIONS sip:example.com SIP/2.0\r\n\r\n", {127, 0, 0, 1}, slow_port},
          1_000
        )
      end)

    assert Task.await(send_call, 2_000) == :transporterror

    # The listener and its accept task remain usable by another client while the
    # first handshake is still blocked.
    assert {:ok, fast} = connect_tls(port, 2_000)
    on_exit(fn -> :ssl.close(fast) end)
    assert until(fn -> count(listener) == 2 end, 1_000)

    # Complete the slow handshake: the deferred upper layer is applied before the
    # listener clears its pending marker.
    assert {:ok, slow_tls} = :ssl.connect(slow, @tls_client_opts, 5_000)
    on_exit(fn -> :ssl.close(slow_tls) end)

    # Send immediately: the server must install nil (the dialog/registrar path)
    # before activating the socket. The old PID upper layer would fail here.
    :ok = :ssl.send(slow_tls, register_message())
    assert {:ok, response} = :ssl.recv(slow_tls, 0, 2_000)
    assert String.starts_with?(response, "SIP/2.0 ")
    refute_receive {:old_upperlayer, :REGISTER, _message}, 100

    assert until(
             fn ->
               state = :sys.get_state(listener)

               not MapSet.member?(state.pending, slow_pid) and
                 not MapSet.member?(state.activating, slow_pid)
             end,
             2_000
           )

    slow_state = :sys.get_state(slow_pid)
    assert slow_state.ready
    assert slow_state.upperlayer == upperlayer
  end

  test "stopping the listener closes a pending handshake" do
    {listener, port} =
      start_listener(handshake_timeout: 10_000, preauth_timeout: 12_000)

    slow = connect_tcp(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    transport = connection_pid(listener)
    assert until(fn -> handshake_in_progress?(transport) end, 2_000)

    GenServer.stop(listener)

    assert until(fn -> not Process.alive?(transport) end, 1_000)

    assert until(
             fn -> match?({:error, :closed}, :gen_tcp.recv(slow, 0, 50)) end,
             1_000
           )
  end

  test "stopping the listener cleanly handles pending and established connections" do
    {listener, port} = start_listener(handshake_timeout: 10_000, preauth_timeout: 0)

    assert {:ok, established} = connect_tls(port, 1_000)
    on_exit(fn -> :ssl.close(established) end)
    assert until(fn -> count(listener) == 1 end, 1_000)
    established_pid = connection_pid(listener)

    assert until(
             fn ->
               state = :sys.get_state(listener)

               not MapSet.member?(state.pending, established_pid) and
                 not MapSet.member?(state.activating, established_pid)
             end,
             1_000
           )

    pending = connect_tcp(port)
    assert until(fn -> count(listener) == 2 end, 1_000)

    pending_pid =
      listener
      |> :sys.get_state()
      |> Map.fetch!(:connections)
      |> Map.values()
      |> Enum.find_value(fn {_ip, _port, pid} ->
        if pid != established_pid, do: pid
      end)

    assert is_pid(pending_pid)
    assert until(fn -> handshake_in_progress?(pending_pid) end, 2_000)

    assert :ok = GenServer.stop(listener)
    assert until(fn -> not Process.alive?(established_pid) end, 1_000)
    assert until(fn -> not Process.alive?(pending_pid) end, 1_000)

    assert until(
             fn -> match?({:error, :closed}, :ssl.recv(established, 0, 50)) end,
             1_000
           )

    assert until(
             fn -> match?({:error, :closed}, :gen_tcp.recv(pending, 0, 50)) end,
             1_000
           )
  end

  test "a handshake state is not routable before activation" do
    {:ok, state} =
      SIP.Transport.TLS.init(
        {:handshake, nil, {127, 0, 0, 1}, 5061, {127, 0, 0, 1}, 5062, 1_000, 0}
      )

    assert state.ready == false

    assert {:reply, :transporterror, ^state} =
             SIP.Transport.TLS.handle_call(
               {:sendmsg, "OPTIONS sip:example.com SIP/2.0\r\n\r\n", {127, 0, 0, 1}, 5062},
               self(),
               state
             )
  end
end
