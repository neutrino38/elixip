defmodule SIP.Test.BlockedListenerConnection do
  @moduledoc false
  use GenServer

  def init({listener, test_pid}) do
    Process.link(listener)
    {:ok, test_pid}
  end

  def handle_call(:block, _from, test_pid) do
    send(test_pid, {:blocking, self()})

    receive do
      :unblock -> {:reply, :ok, test_pid}
    end
  end
end

defmodule SIP.Test.TransportWSSHandshakeTest do
  @moduledoc """
  Bounded WSS upgrades and pre-auth slots, including slow HTTP header drips.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias SIP.Transport.WSSListener

  @certs Path.expand("../certs", __DIR__)
  @tls_opts [
    :binary,
    {:active, false},
    {:verify, :verify_none},
    {:versions, [:"tlsv1.2"]}
  ]
  @wss_opts [secure: true, verify: false, versions: [:"tlsv1.2"], protocol: ["sip"]]

  defp start_listener(opts) do
    listener_opts =
      [
        certfile: Path.join(@certs, "certificate.pem"),
        keyfile: Path.join(@certs, "private_key.pem")
      ] ++ opts

    {:ok, pid} = GenServer.start(WSSListener, {:all, 0, listener_opts})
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

  defp connect_raw_tls(port) do
    {:ok, socket} = :ssl.connect({127, 0, 0, 1}, port, @tls_opts, 1_000)
    on_exit(fn -> :ssl.close(socket) end)
    socket
  end

  defp connect_wss_nothrow(port) do
    {:ok, Socket.Web.connect!("127.0.0.1", port, @wss_opts ++ [timeout: 1_000])}
  rescue
    error -> {:error, error}
  catch
    kind, reason -> {:error, {kind, reason}}
  end

  defp connect_wss(port) do
    assert {:ok, ws} = connect_wss_nothrow(port)
    on_exit(fn -> Socket.Web.abort(ws) end)
    ws
  end

  defp count(pid), do: WSSListener.connection_count(pid)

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
          {SIP.Transport.WSS, :handle_cast, _, _} -> true
          _ -> false
        end)

      _ ->
        false
    end
  end

  defp upgrade_request(extra_headers) do
    "GET / HTTP/1.1\r\n" <>
      "Host: 127.0.0.1\r\n" <>
      "Upgrade: websocket\r\n" <>
      "Connection: Upgrade\r\n" <>
      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" <>
      "Sec-WebSocket-Version: 13\r\n" <>
      "Sec-WebSocket-Protocol: sip\r\n" <> extra_headers <> "\r\n"
  end

  defp assert_ssl_closed(socket) do
    assert until(
             fn -> match?({:error, :closed}, :ssl.recv(socket, 0, 100)) end,
             2_000
           )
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
    Via: SIP/2.0/WSS 127.0.0.1:5061;branch=z9hG4bK#{uniq}\r
    From: <sip:testuser@example.com>;tag=#{uniq}\r
    To: <sip:testuser@example.com>\r
    Call-ID: wss-pending-#{uniq}@127.0.0.1\r
    CSeq: 1 REGISTER\r
    Contact: <sip:testuser@127.0.0.1:5061;transport=wss>\r
    Max-Forwards: 70\r
    Content-Length: 0\r
    \r
    """
  end

  test "a slow HTTP upgrade neither blocks another client nor resets the deadline" do
    {listener, port} =
      start_listener(handshake_timeout: 600, preauth_timeout: 3_000)

    slow = connect_raw_tls(port)
    :ok = :ssl.send(slow, "GET / HTTP/1.1\r\n")
    assert until(fn -> count(listener) == 1 end, 1_000)

    fast = connect_wss(port)
    assert until(fn -> count(listener) == 2 end, 1_000)

    for n <- 1..10 do
      Process.sleep(100)

      case :ssl.send(slow, "X-Fill: #{n}\r\n") do
        :ok -> :ok
        {:error, _closed} -> :ok
      end
    end

    # A recv timeout re-armed by the last header would expire at ~1600 ms. The
    # shared 600 ms deadline has already released the slow slot; allow 400 ms.
    assert until(fn -> count(listener) == 1 end, 400)
    assert_ssl_closed(slow)

    Socket.Web.abort(fast)
    assert until(fn -> count(listener) == 0 end, 1_000)
  end

  test "an upgrade in progress counts towards max_connections" do
    {listener, port} =
      start_listener(
        max_connections: 1,
        handshake_timeout: 1_500,
        preauth_timeout: 2_000
      )

    slow = connect_raw_tls(port)
    :ok = :ssl.send(slow, "GET / HTTP/1.1\r\n")
    assert until(fn -> count(listener) == 1 end, 1_000)

    assert {:error, _reason} = connect_wss_nothrow(port)
    assert count(listener) == 1
    assert_ssl_closed(slow)
  end

  test "the upgrade header limit admits 100 and rejects 101 including repeated fields" do
    {listener, port} =
      start_listener(handshake_timeout: 2_000, preauth_timeout: 3_000)

    # upgrade_request/1 carries six base headers; repeated fields count too.
    accepted = connect_raw_tls(port)
    hundred = List.duplicate("X-Flood: x\r\n", 94) |> Enum.join()
    :ok = :ssl.send(accepted, upgrade_request(hundred))
    assert {:ok, response} = :ssl.recv(accepted, 0, 1_000)
    assert String.starts_with?(response, "HTTP/1.1 101")
    :ssl.close(accepted)
    assert until(fn -> count(listener) == 0 end, 1_000)

    rejected = connect_raw_tls(port)
    hundred_and_one = List.duplicate("X-Flood: x\r\n", 95) |> Enum.join()
    :ok = :ssl.send(rejected, upgrade_request(hundred_and_one))

    assert_ssl_closed(rejected)
    assert until(fn -> count(listener) == 0 end, 1_000)
  end

  test "pongs and CRLF keepalives do not re-arm the pre-auth deadline" do
    {listener, port} =
      start_listener(handshake_timeout: 500, preauth_timeout: 800)

    ws = connect_wss(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    try do
      for n <- 1..12 do
        Process.sleep(100)

        frame = if rem(n, 2) == 0, do: {:pong, "ka"}, else: {:text, "\r\n\r\n"}
        Socket.Web.send!(ws, frame)
      end
    rescue
      _error in Socket.Error -> :ok
    end

    # Re-arming 800 ms after the last frame (~1200 ms) would close at ~2000 ms.
    # The absolute deadline closes at ~800 ms; allow 500 ms for scheduling.
    assert until(fn -> count(listener) == 0 end, 500)
  end

  test "a successful authentication cancels the WSS pre-auth deadline" do
    {listener, port} =
      start_listener(handshake_timeout: 500, preauth_timeout: 800)

    ws = connect_wss(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    transport = connection_pid(listener)
    GenServer.cast(transport, :authenticated)
    Process.sleep(1_000)

    assert count(listener) == 1
    assert Process.alive?(transport)
    Socket.Web.abort(ws)
  end

  test "listener calls do not wait for or route through a pending WSS upgrade" do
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

    slow = connect_raw_tls(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    slow_pid = connection_pid(listener)
    assert until(fn -> handshake_in_progress?(slow_pid) end, 2_000)
    {:ok, {_, slow_port}} = :ssl.sockname(slow)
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

    # A second client completes its whole TLS + WebSocket upgrade while the first
    # HTTP upgrade is still blocked.
    fast = connect_wss(port)
    assert until(fn -> count(listener) == 2 end, 1_000)

    # Complete the slow upgrade and verify that its deferred upper layer was
    # applied before the listener cleared the pending marker.
    :ok = :ssl.send(slow, upgrade_request(""))
    assert {:ok, response} = :ssl.recv(slow, 0, 2_000)
    assert String.starts_with?(response, "HTTP/1.1 101")

    # Deliver a frame immediately after the 101. The server must install nil (the
    # dialog/registrar path) before starting its reader, not the old PID upper layer.
    slow_ws = %Socket.Web{socket: slow, mask: true}
    Socket.Web.send!(slow_ws, {:text, register_message()})
    assert {:ok, {:text, response}} = Socket.Web.recv(slow_ws, timeout: 2_000)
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
    Socket.Web.abort(fast)
  end

  test "stopping the listener closes an established open-trunk WSS connection" do
    {listener, port} = start_listener(handshake_timeout: 1_000, preauth_timeout: 0)
    ws = connect_wss(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    transport = connection_pid(listener)

    assert until(
             fn ->
               state = :sys.get_state(listener)

               not MapSet.member?(state.pending, transport) and
                 not MapSet.member?(state.activating, transport)
             end,
             1_000
           )

    reader = :sys.get_state(transport).socket.active_pid
    assert is_pid(reader)

    GenServer.stop(listener)

    assert until(
             fn -> not Process.alive?(transport) and not Process.alive?(reader) end,
             1_000
           )

    assert_ssl_closed(ws.socket)
  end

  test "a brutal listener exit does not orphan connections during cleanup" do
    {listener, _port} = start_listener(handshake_timeout: 1_000, preauth_timeout: 0)
    test_pid = self()

    transports =
      for _ <- 1..2 do
        {:ok, pid} =
          GenServer.start(SIP.Test.BlockedListenerConnection, {listener, test_pid})

        spawn(fn -> GenServer.call(pid, :block) end)
        pid
      end

    Enum.each(transports, fn pid ->
      assert_receive {:blocking, ^pid}, 1_000
    end)

    on_exit(fn ->
      Enum.each(transports, fn pid ->
        if Process.alive?(pid) do
          send(pid, :unblock)
          Process.exit(pid, :kill)
        end
      end)
    end)

    connections =
      Map.new(transports, fn pid ->
        {make_ref(), {{127, 0, 0, 1}, 5060, pid}}
      end)

    :sys.replace_state(listener, fn state -> %{state | connections: connections} end)

    stopper =
      Task.async(fn ->
        try do
          GenServer.stop(listener)
        catch
          :exit, _ -> :ok
        end
      end)

    assert until(
             fn ->
               case Process.info(listener, :current_stacktrace) do
                 {:current_stacktrace, stacktrace} ->
                   Enum.any?(stacktrace, fn
                     {GenServer, :stop, _, _} -> true
                     _ -> false
                   end)

                 _ ->
                   false
               end
             end,
             1_000
           )

    Process.exit(listener, :kill)
    assert Task.await(stopper, 1_000) == :ok
    assert until(fn -> Enum.all?(transports, &(not Process.alive?(&1))) end, 2_000)
  end

  test "a WSS handshake state is not routable before activation" do
    {:ok, state} =
      SIP.Transport.WSS.init(
        {:handshake, nil, {127, 0, 0, 1}, 5061, {127, 0, 0, 1}, 5062, 1_000, 0}
      )

    assert state.ready == false

    assert {:reply, :transporterror, ^state} =
             SIP.Transport.WSS.handle_call(
               {:sendmsg, "OPTIONS sip:example.com SIP/2.0\r\n\r\n", {127, 0, 0, 1}, 5062},
               self(),
               state
             )
  end
end
