defmodule SIP.Transport.TCPListener do
  @moduledoc """
  TCP listener for inbound SIP connections. Binds a server socket, accepts
  connections, and spawns one SIP.Transport.TCP instance per accepted connection.

  Configurable limit: config :elixip2, :tcp_max_connections, 100
  Pre-auth deadline: config :elixip2, :tcp_preauth_timeout, 60_000 ms

  Ownership transfer sequence
  ----------------------------
  The accept Task owns each accepted socket. It calls
  `GenServer.call(listener, {:spawn_connection, socket})` synchronously to have
  the Listener create the TCP GenServer and register the connection. The Listener
  returns the TCP pid; the Task then transfers ownership
  (`Socket.TCP.process/2`) and tells the TCP process to activate itself
  (`:activate_socket` cast). Only the socket owner may transfer ownership, so this
  sequence must stay in the Task.

  The WSS listener runs the same sequence, but its activation starts a reader
  process because WebSocket frames have to be parsed. A TCP socket in active mode
  delivers `{:tcp, socket, data}` to its owner itself, so there is nothing to
  spawn and nothing to monitor here.
  """
  use GenServer
  require Logger
  require SIP.Transport.ImplHelpers
  require Socket.TCP

  @transport_str "tcp"
  def transport_str, do: @transport_str

  @default_max_connections 100

  # ---- Public API -----------------------------------------------------------

  # The 3-tuple form carries per-listener options (see init/1) — used by kelixip's
  # supervised listeners, one child per [[listen]] entry (kelixip design §2.1).
  @spec start_link({:all | :inet.ip_address(), :inet.port_number()}) :: GenServer.on_start()
  @spec start_link({:all | :inet.ip_address(), :inet.port_number(), keyword()}) ::
          GenServer.on_start()
  def start_link({addr, port}), do: GenServer.start_link(__MODULE__, {addr, port, []})

  def start_link({addr, port, opts}) when is_list(opts),
    do: GenServer.start_link(__MODULE__, {addr, port, opts})

  @spec start({:all | :inet.ip_address(), :inet.port_number()}) :: GenServer.on_start()
  def start({addr, port}), do: GenServer.start(__MODULE__, {addr, port, []})

  @doc "Returns the number of accepted inbound connections, including pending activation."
  @spec connection_count(pid()) :: non_neg_integer()
  def connection_count(pid), do: GenServer.call(pid, :connection_count)

  # ---- GenServer callbacks --------------------------------------------------

  # Accept an optional keyword list as third element so tests can override
  # :max_connections without touching the application environment. :family
  # (:ipv4 | :ipv6) picks the family of the address advertised in Via/Contact
  # when addr is :all; with an explicit addr the family comes from the address.
  @impl true
  def init({addr, port, opts}) do
    family = SIP.NetUtils.address_family(addr) || Keyword.get(opts, :family, :ipv4)
    localip = resolve_localip(addr, family)

    max_conn =
      Keyword.get(
        opts,
        :max_connections,
        Application.get_env(:elixip2, :tcp_max_connections, @default_max_connections)
      )

    preauth_timeout = SIP.Transport.PreAuth.configured(:tcp_preauth_timeout, opts)

    bind_addr = wildcard_of(addr, family)

    # Socket.TCP.listen/2 binds passive and with SO_REUSEADDR on its own; the
    # accept Task activates each connection later, once its owner is set. No
    # `version:` — the bind address carries its family, and stating both lets them
    # disagree: `:all` still binds 0.0.0.0, so a v6 listener on it would exit
    # :badarg out of `init/1` instead of the IPv4 socket it silently gets today.
    listen_opts = [packet: :raw, local: [address: bind_addr]] ++ v6only_opt(family)

    case localip && Socket.TCP.listen(port, listen_opts) do
      {:ok, listen_socket} ->
        {_bound_ip, actual_port} = Socket.local!(listen_socket)
        listener_pid = self()
        Task.start_link(fn -> accept_loop(listen_socket, listener_pid) end)

        Logger.info(
          module: __MODULE__,
          message: "TCP listener started on #{SIP.NetUtils.sip_host(localip)}:#{actual_port}"
        )

        state = %{
          localip: localip,
          localport: actual_port,
          socket: listen_socket,
          upperlayer: nil,
          max_connections: max_conn,
          preauth_timeout: preauth_timeout,
          connections: %{}
        }

        {:ok, state}

      nil ->
        Logger.error(
          module: __MODULE__,
          message: "No local #{family} address to advertise. Check your network configuration"
        )

        {:stop, :networkdown}

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message: "Failed to bind TCP socket on port #{port}: #{inspect(reason)}"
        )

        {:stop, reason}
    end
  end

  @impl true
  def handle_call({:setupperlayer, ul}, _from, state)
      when is_pid(ul) or is_function(ul, 2) or is_nil(ul) do
    Enum.each(state.connections, fn {_ref, {_ip, _port, pid}} ->
      GenServer.call(pid, {:setupperlayer, ul})
    end)

    {:reply, :ok, %{state | upperlayer: ul}}
  end

  def handle_call(:connection_count, _from, state) do
    {:reply, map_size(state.connections), state}
  end

  def handle_call(:getlocalipandport, _from, state) do
    {:reply, {:ok, state.localip, state.localport}, state}
  end

  def handle_call({:sendmsg, msg, dest_ip, dest_port}, _from, state) do
    case find_connection(state.connections, dest_ip, dest_port) do
      nil ->
        {:reply, {:error, :no_connection}, state}

      pid ->
        result = GenServer.call(pid, {:sendmsg, msg, dest_ip, dest_port})
        {:reply, result, state}
    end
  end

  # Called synchronously by the accept Task, which owns the socket.
  # Returns {:ok, conn_pid} on success or :rejected when the limit is reached
  # (the Listener closes the socket in that case).
  def handle_call({:spawn_connection, client_socket}, _from, state) do
    if map_size(state.connections) >= state.max_connections do
      Logger.warning(
        module: __MODULE__,
        message:
          "TCP connection limit (#{state.max_connections}) reached — rejecting inbound connection"
      )

      # HIGH-03: cap exhaustion is an attack on the listener itself; name the
      # peer the cap refused. The socket is still ours to ask here.
      {peer_ip, peer_port} =
        case Socket.remote(client_socket) do
          {:ok, peer} -> peer
          _ -> {nil, nil}
        end

      SIP.Transport.ImplHelpers.report_incident(
        :transport_error,
        "TCP",
        peer_ip,
        peer_port,
        :max_connections
      )

      Socket.close(client_socket)
      {:reply, :rejected, state}
    else
      {:ok, {peer_ip, peer_port}} = Socket.remote(client_socket)

      case GenServer.start_link(
             SIP.Transport.TCP,
             {:inbound, client_socket, state.localip, state.localport, peer_ip, peer_port,
              state.preauth_timeout}
           ) do
        {:ok, conn_pid} ->
          unless is_nil(state.upperlayer) do
            GenServer.call(conn_pid, {:setupperlayer, state.upperlayer})
          end

          ref = Process.monitor(conn_pid)
          connections = Map.put(state.connections, ref, {peer_ip, peer_port, conn_pid})

          Logger.debug(
            module: __MODULE__,
            message:
              "Accepted TCP connection from #{SIP.NetUtils.ip2string(peer_ip)}:#{peer_port}"
          )

          {:reply, {:ok, conn_pid}, %{state | connections: connections}}

        {:error, reason} ->
          Logger.error(
            module: __MODULE__,
            message: "Failed to start TCP connection handler: #{inspect(reason)}"
          )

          Socket.close(client_socket)
          {:reply, :rejected, state}
      end
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    connections = Map.delete(state.connections, ref)
    {:noreply, %{state | connections: connections}}
  end

  @impl true
  def terminate(_reason, state) do
    Socket.close(state.socket)
    SIP.Transport.ImplHelpers.stop_listener_connections(state)
  end

  # ---- Private helpers ------------------------------------------------------

  # The accept loop runs in a Task linked to the Listener. It owns each accepted
  # socket and is therefore the only process that may call controlling_process.
  defp accept_loop(listen_socket, listener_pid) do
    case Socket.TCP.accept(listen_socket) do
      {:ok, client_socket} ->
        case GenServer.call(listener_pid, {:spawn_connection, client_socket}) do
          {:ok, conn_pid} ->
            case Socket.TCP.process(client_socket, conn_pid) do
              :ok ->
                GenServer.cast(conn_pid, :activate_socket)

              error ->
                Logger.warning(
                  module: __MODULE__,
                  message: "TCP controlling_process failed: #{inspect(error)}"
                )

                Socket.close(client_socket)

                try do
                  GenServer.stop(conn_pid)
                catch
                  :exit, _ -> :ok
                end
            end

          :rejected ->
            # Listener already closed the socket.
            :ok
        end

        accept_loop(listen_socket, listener_pid)

      {:error, :closed} ->
        :ok

      {:error, reason} ->
        Logger.warning(module: __MODULE__, message: "TCP accept error: #{inspect(reason)}")
        accept_loop(listen_socket, listener_pid)
    end
  end

  # `:all` is every interface **of this listener's family**. It was the IPv4
  # wildcard whatever the family, so a listener told :ipv6 resolved an IPv6
  # address for its Via and its Contact and then bound an IPv4 socket.
  defp wildcard_of(:all, :ipv6), do: {0, 0, 0, 0, 0, 0, 0, 0}
  defp wildcard_of(:all, _family), do: {0, 0, 0, 0}
  defp wildcard_of(addr, _family), do: addr

  # A dual-stack IPv6 socket holds the IPv4 wildcard as well, so on a host that
  # carries both families a `[[listen]]` entry with no addr — one listener per
  # family, same port — fails to bind the second one with :eaddrinuse. IPV6_V6ONLY
  # is set before the bind or not at all.
  defp v6only_opt(:ipv6), do: [v6only: true]
  defp v6only_opt(_family), do: []

  # nil when the host carries no address of the requested family: the listener
  # would then have nothing to write in a Via or a Contact.
  defp resolve_localip(:all, family), do: SIP.NetUtils.get_local_ips([family]) |> List.first()
  defp resolve_localip(ip, _family), do: ip

  defp find_connection(connections, dest_ip, dest_port) do
    connections
    |> Map.values()
    |> Enum.find_value(fn {ip, port, pid} ->
      if ip == dest_ip and port == dest_port, do: pid
    end)
  end
end
