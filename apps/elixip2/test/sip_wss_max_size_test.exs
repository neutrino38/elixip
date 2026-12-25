defmodule SIP.Test.WSSMaxSizeTest do
  @moduledoc """
  The SIP message bound must be enforced by WebSocket framing, before a peer can
  make us allocate an arbitrary frame or an unbounded sequence of fragments.

  These tests use the real WSS listener and real outbound connections. They also
  cover plain WS, which shares the outbound helper but not the TLS listener.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias SIP.Transport.ImplHelpers

  @limit 32
  @certs Path.expand("../certs", __DIR__)
  @client_opts [
    secure: true,
    verify: false,
    versions: [:"tlsv1.2"],
    protocol: ["sip"],
    timeout: 2_000
  ]

  setup do
    previous = [
      max_message_size: Application.fetch_env(:elixip2, :max_message_size),
      tls_verify: Application.fetch_env(:elixip2, :tls_verify),
      wss_keepalive_period: Application.fetch_env(:elixip2, :wss_keepalive_period)
    ]

    Application.put_env(:elixip2, :max_message_size, @limit)
    Application.put_env(:elixip2, :wss_keepalive_period, 0)
    # These framing tests use the repository's self-signed certificate. Keep the
    # insecure exception local to them; production and the default tests verify.
    Application.put_env(:elixip2, :tls_verify, false)

    on_exit(fn ->
      restore(:max_message_size, previous[:max_message_size])
      restore(:tls_verify, previous[:tls_verify])
      restore(:wss_keepalive_period, previous[:wss_keepalive_period])
    end)

    # Every oversized refusal below is a security incident (HIGH-02); collect
    # what the transport reports.
    SIP.Test.SecuritySink.install()

    :ok
  end

  defp restore(key, {:ok, value}), do: Application.put_env(:elixip2, key, value)
  defp restore(key, :error), do: Application.delete_env(:elixip2, key)

  defp start_wss_listener do
    opts = [
      certfile: Path.join(@certs, "certificate.pem"),
      keyfile: Path.join(@certs, "private_key.pem")
    ]

    {:ok, pid} = GenServer.start(SIP.Transport.WSSListener, {:all, 0, opts})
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

  defp connect(port) do
    ws = Socket.Web.connect!("127.0.0.1", port, @client_opts)
    on_exit(fn -> Socket.Web.abort(ws) end)
    ws
  end

  defp start_ws_server do
    listener = Socket.Web.listen!(0)
    {_ip, port} = Socket.Web.local!(listener)
    on_exit(fn -> Socket.Web.abort(listener) end)

    parent = self()

    {:ok, server_pid} =
      Task.start(fn ->
        server =
          listener
          |> Socket.Web.accept!()
          |> Socket.Web.accept!()

        send(parent, {:ws_server, self(), server})
        Process.sleep(:infinity)
      end)

    on_exit(fn ->
      if Process.alive?(server_pid), do: Process.exit(server_pid, :kill)
    end)

    {port, server_pid}
  end

  defp inbound_reader_pid(listener) do
    until!(
      fn ->
        with [{_, _, transport_pid}] <-
               listener |> :sys.get_state() |> Map.fetch!(:connections) |> Map.values(),
             %{socket: %Socket.Web{active_pid: reader_pid}} <- :sys.get_state(transport_pid),
             true <- is_pid(reader_pid) do
          reader_pid
        else
          _ -> false
        end
      end,
      2_000
    )
  end

  defp synchronize(socket) do
    Socket.Web.ping!(socket, "sync")
    assert {:ok, {:pong, "sync"}} = Socket.Web.recv(socket, timeout: 5_000)
  end

  defp reader_memory(reader) do
    :erlang.garbage_collect(reader)
    {:memory, size} = Process.info(reader, :memory)
    size
  end

  defp assert_empty_fragments_bounded(socket, reader) do
    synchronize(socket)
    before_memory = reader_memory(reader)

    Socket.Web.send!(socket, {:fragmented, :binary, ""})

    for _ <- 2..20_000 do
      Socket.Web.send!(socket, {:fragmented, :continuation, ""})
    end

    synchronize(socket)
    after_memory = reader_memory(reader)

    assert after_memory <= before_memory + 65_536,
           "reader memory grew from #{before_memory} to #{after_memory} bytes"
  end

  defp bytes(count), do: :binary.copy(<<7>>, count)

  # A client frame header with the mask bit set. Deliberately no masking key or
  # payload follows: an announced length past the bound must be refused before
  # socket2 tries to read either of them.
  defp masked_header(opcode, length, fin \\ 1) do
    cond do
      length <= 125 ->
        <<fin::1, 0::3, opcode::4, 1::1, length::7>>

      length <= 65_535 ->
        <<fin::1, 0::3, opcode::4, 1::1, 126::7, length::16>>

      true ->
        <<fin::1, 0::3, opcode::4, 1::1, 127::7, length::64>>
    end
  end

  defp raw(%Socket.Web{socket: socket}, bytes), do: Socket.Stream.send!(socket, bytes)

  defp assert_message_too_big(ws, listener) do
    assert {:ok, {:close, :message_too_big, _data}} =
             Socket.Web.recv(ws, timeout: 2_000)

    assert until(fn -> SIP.Transport.WSSListener.connection_count(listener) == 0 end, 2_000)

    # HIGH-02: a frame or fragment sequence past the bound is an attack on the
    # memory budget, and the close it earns is reported as an incident, not
    # only logged as one more WSS hang-up.
    assert_receive {:incident, incident}, 1_000
    assert incident.type == :invalid_packet
    assert incident.reason == :too_large
    assert incident.proto == "WSS"
    assert incident.src == {127, 0, 0, 1}
    assert is_integer(incident.port)
  end

  test "an inbound frame announcing more than the limit is refused before its payload" do
    {listener, port} = start_wss_listener()
    ws = connect(port)
    assert until(fn -> SIP.Transport.WSSListener.connection_count(listener) == 1 end, 2_000)

    raw(ws, masked_header(2, @limit + 1))

    assert_message_too_big(ws, listener)
  end

  test "fragments over the aggregate limit are refused before a final frame" do
    {listener, port} = start_wss_listener()
    ws = connect(port)
    assert until(fn -> SIP.Transport.WSSListener.connection_count(listener) == 1 end, 2_000)

    # Each frame is below the 32-byte limit, but their sum is not. No :end frame
    # is sent: the second continuation alone must already close the connection.
    Socket.Web.send!(ws, {:fragmented, :binary, bytes(20)})
    Socket.Web.send!(ws, {:fragmented, :continuation, bytes(20)})

    assert_message_too_big(ws, listener)
  end

  test "a fragmented message at the exact limit passes and one byte more fails" do
    Application.put_env(:elixip2, :max_message_size, 4)
    {listener, port} = start_wss_listener()
    ws = connect(port)
    assert until(fn -> SIP.Transport.WSSListener.connection_count(listener) == 1 end, 2_000)

    Socket.Web.send!(ws, {:fragmented, :text, "\r"})
    Socket.Web.send!(ws, {:fragmented, :continuation, "\n\r"})
    Socket.Web.send!(ws, {:fragmented, :end, "\n"})

    assert {:ok, {:text, "\r\n"}} = Socket.Web.recv(ws, timeout: 2_000)
    assert SIP.Transport.WSSListener.connection_count(listener) == 1

    Socket.Web.send!(ws, {:binary, bytes(5)})
    assert_message_too_big(ws, listener)
  end

  test "empty fragments do not grow an inbound WSS reader's memory" do
    {listener, port} = start_wss_listener()
    ws = connect(port)
    reader = inbound_reader_pid(listener)

    assert_empty_fragments_bounded(ws, reader)
    assert SIP.Transport.WSSListener.connection_count(listener) == 1
  end

  test "empty fragments do not grow an outbound WS reader's memory" do
    {port, server_pid} = start_ws_server()
    state = ImplHelpers.connect(%{destip: "localhost", destport: port}, :ws, 2_000)
    on_exit(fn -> Socket.Web.abort(state.socket) end)

    assert_receive {:ws_server, ^server_pid, server}, 2_000
    assert state.socket.max_size == @limit
    assert is_pid(state.socket.active_pid)

    assert_empty_fragments_bounded(server, state.socket.active_pid)
  end

  test "an outbound WSS connection captures the configured SIP limit" do
    {_listener, port} = start_wss_listener()

    state =
      ImplHelpers.connect(%{destip: "127.0.0.1", destport: port}, :wss, 2_000)

    on_exit(fn -> Socket.Web.abort(state.socket) end)
    assert state.socket.max_size == @limit
  end

  test "an outbound WS connection captures the same configured SIP limit" do
    {port, server_pid} = start_ws_server()
    state = ImplHelpers.connect(%{destip: "localhost", destport: port}, :ws, 2_000)
    on_exit(fn -> Socket.Web.abort(state.socket) end)

    assert_receive {:ws_server, ^server_pid, _server}, 2_000
    assert state.socket.max_size == @limit
  end
end
