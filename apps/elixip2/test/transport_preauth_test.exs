defmodule SIP.Test.TransportPreAuthTest do
  @moduledoc """
  Inbound connections get an absolute pre-auth deadline, not an idle timer that
  unauthenticated traffic can keep resetting.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias SIP.Transport.{PreAuth, TCPListener}

  defp start_listener(opts) do
    {:ok, pid} = GenServer.start(TCPListener, {:all, 0, opts})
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
    {:ok, socket} =
      :gen_tcp.connect(~c"127.0.0.1", port, [:binary, {:active, false}], 1_000)

    on_exit(fn -> :gen_tcp.close(socket) end)
    socket
  end

  defp count(pid), do: TCPListener.connection_count(pid)

  defp connection_pid(listener) do
    [{_, _, pid}] =
      listener
      |> :sys.get_state()
      |> Map.fetch!(:connections)
      |> Map.values()

    pid
  end

  defp expire_now(listener) do
    transport = connection_pid(listener)
    %{preauth_timer: {_, previous_timer}} = :sys.get_state(transport)
    Process.cancel_timer(previous_timer)

    token = make_ref()
    timer = Process.send_after(transport, {:preauth_timeout, token}, 60_000)
    on_exit(fn -> Process.cancel_timer(timer) end)

    :sys.replace_state(transport, fn state ->
      state
      |> Map.put(:preauth_timer, {token, timer})
      |> Map.put(:preauth_deadline, System.monotonic_time(:millisecond) - 1)
    end)

    {transport, token}
  end

  test "an idle inbound TCP connection expires and releases its slot" do
    SIP.Test.SecuritySink.install()
    {listener, port} = start_listener(preauth_timeout: 100)
    connect(port)

    assert until(fn -> count(listener) == 1 end, 1_000)
    assert until(fn -> count(listener) == 0 end, 2_000)

    # HIGH-03: the expiry of an unauthenticated slot is an attack signal, and
    # the incident names the peer that held it.
    assert_receive {:incident, incident}, 1_000
    assert incident.type == :transport_error
    assert incident.reason == :preauth_timeout
    assert incident.proto == "TCP"
    assert incident.src == {127, 0, 0, 1}
    assert is_integer(incident.port)
  end

  test "unauthenticated traffic does not re-arm the absolute deadline" do
    {listener, port} = start_listener(preauth_timeout: 600)
    socket = connect(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    for _ <- 1..10 do
      Process.sleep(100)

      case :gen_tcp.send(socket, "INVITE sip:bob@example.com SIP/2.0\r\n") do
        :ok -> :ok
        # The absolute deadline may close the socket in the middle of the loop.
        {:error, reason} when reason in [:closed, :enotconn] -> :ok
      end
    end

    # Traffic until ~1000 ms would push a re-arming 600 ms timer to ~1600 ms.
    # The absolute deadline closes at ~600 ms; allow 400 ms for scheduling.
    assert until(fn -> count(listener) == 0 end, 400)
  end

  test "a successful authentication cancels the deadline" do
    {listener, port} = start_listener(preauth_timeout: 150)
    socket = connect(port)
    assert until(fn -> count(listener) == 1 end, 1_000)

    transport = connection_pid(listener)
    GenServer.cast(transport, :authenticated)
    Process.sleep(250)

    assert count(listener) == 1
    assert Process.alive?(transport)

    :gen_tcp.close(socket)
    assert until(fn -> count(listener) == 0 end, 1_000)
  end

  test "the deadline can be disabled explicitly for an open trunk" do
    {listener, port} = start_listener(preauth_timeout: 0)
    connect(port)

    assert until(fn -> count(listener) == 1 end, 1_000)
    Process.sleep(150)
    assert count(listener) == 1
  end

  test "stopping the listener closes an open-trunk connection" do
    {listener, port} = start_listener(preauth_timeout: 0)
    socket = connect(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    transport = connection_pid(listener)

    GenServer.stop(listener)

    assert until(fn -> not Process.alive?(transport) end, 1_000)

    assert until(
             fn -> match?({:error, :closed}, :gen_tcp.recv(socket, 0, 50)) end,
             1_000
           )
  end

  test "cancelled and obsolete timeout tokens are ignored" do
    token = make_ref()
    timer = Process.send_after(self(), {:preauth_timeout, token}, 60_000)

    state = %{
      preauth_timer: {token, timer},
      preauth_deadline: System.monotonic_time(:millisecond) + 60_000
    }

    assert PreAuth.timeout?(state, {:preauth_timeout, token})
    refute PreAuth.timeout?(state, {:preauth_timeout, make_ref()})

    cancelled = PreAuth.authenticated(state)
    refute PreAuth.timeout?(cancelled, {:preauth_timeout, token})
    refute_receive {:preauth_timeout, ^token}, 20
  end

  test "a late authentication cannot erase an already due timeout" do
    {listener, port} = start_listener(preauth_timeout: 60_000)
    connect(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    {transport, token} = expire_now(listener)

    # Signals from this process to the transport are ordered: authentication is
    # handled first, then the already due timeout must still close the connection.
    GenServer.cast(transport, :authenticated)
    send(transport, {:preauth_timeout, token})

    assert until(fn -> count(listener) == 0 end, 1_000)
    refute Process.alive?(transport)
  end

  test "a timeout handled before authentication cannot be cancelled retroactively" do
    {listener, port} = start_listener(preauth_timeout: 60_000)
    connect(port)
    assert until(fn -> count(listener) == 1 end, 1_000)
    {transport, token} = expire_now(listener)

    send(transport, {:preauth_timeout, token})
    GenServer.cast(transport, :authenticated)

    assert until(fn -> count(listener) == 0 end, 1_000)
    refute Process.alive?(transport)
  end

  test "timeout configuration is validated" do
    assert PreAuth.configured(:tcp_preauth_timeout, []) == 60_000
    assert PreAuth.validate!(:infinity) == :infinity
    assert PreAuth.validate_deadlines!(100, 100) == :ok
    assert PreAuth.validate_deadlines!(100, :infinity) == :ok

    assert_raise ArgumentError, fn -> PreAuth.validate!(-1) end
    assert_raise ArgumentError, fn -> PreAuth.validate!("1 minute") end

    assert_raise ArgumentError, ~r/must not exceed/, fn ->
      PreAuth.validate_deadlines!(101, 100)
    end
  end
end
