defmodule SIP.Transport.TLSListener do
  @moduledoc """
  TLS listener for inbound SIP connections. Binds a TLS server socket, accepts
  connections, and spawns one SIP.Transport.TLS instance per accepted connection.

  Configuration keys (application env :elixip2):
    :tls_max_connections  — connection cap, including handshakes (default 100)
    :tls_handshake_timeout — absolute TLS handshake deadline (default 10_000 ms)
    :tls_preauth_timeout  — absolute pre-authentication deadline (default 60_000 ms)
    :tls_certfile         — path to PEM certificate (default "certs/certificate.pem")
    :tls_keyfile          — path to PEM private key  (default "certs/private_key.pem")

  Ownership transfer sequence
  ----------------------------
  The accept Task registers each raw socket BEFORE the TLS handshake, so pending
  and established connections share the same cap. It transfers ownership with
  `Socket.SSL.process/2` and casts `:activate_socket`; the connection GenServer
  then performs the handshake itself. A slow peer therefore blocks only its own
  connection process, not the accept loop. Before activation, the transport
  synchronously fetches the latest upper layer from the listener, which never
  calls it back. sendmsg fails while pending/activating. Only the socket owner
  may transfer ownership, so the transfer stays in the accept Task.
  """
  use GenServer
  require Logger
  require SIP.Transport.ImplHelpers
  require Socket.SSL

  @transport_str "tls"
  def transport_str, do: @transport_str

  @default_max_connections 100
  @handshake_timeout 10_000
  @default_certfile "certs/certificate.pem"
  @default_keyfile "certs/private_key.pem"

  # ---- Public API -----------------------------------------------------------

  # The 3-tuple form carries per-listener options (see init/1) — used by kelixip's
  # supervised listeners to pass the per-listener cert/key (kelixip design §3.1).
  @spec start_link({:all | :inet.ip_address(), :inet.port_number()}) :: GenServer.on_start()
  @spec start_link({:all | :inet.ip_address(), :inet.port_number(), keyword()}) ::
          GenServer.on_start()
  def start_link({addr, port}), do: GenServer.start_link(__MODULE__, {addr, port, []})

  def start_link({addr, port, opts}) when is_list(opts),
    do: GenServer.start_link(__MODULE__, {addr, port, opts})

  @spec start({:all | :inet.ip_address(), :inet.port_number()}) :: GenServer.on_start()
  def start({addr, port}), do: GenServer.start(__MODULE__, {addr, port, []})

  @doc "Returns the number of accepted inbound TLS connections, including handshakes."
  @spec connection_count(pid()) :: non_neg_integer()
  def connection_count(pid), do: GenServer.call(pid, :connection_count)

  # ---- GenServer callbacks --------------------------------------------------

  # Accept an optional keyword list as third element for overrides in tests
  # (:max_connections, :certfile, :keyfile). :family (:ipv4 | :ipv6) picks the
  # family of the address advertised in Via/Contact when addr is :all; with an
  # explicit addr the family comes from the address.
  @impl true
  def init({addr, port, opts}) do
    family = SIP.NetUtils.address_family(addr) || Keyword.get(opts, :family, :ipv4)
    localip = resolve_localip(addr, family)

    max_conn =
      Keyword.get(
        opts,
        :max_connections,
        Application.get_env(:elixip2, :tls_max_connections, @default_max_connections)
      )

    handshake_timeout =
      opts
      |> Keyword.get(
        :handshake_timeout,
        Application.get_env(:elixip2, :tls_handshake_timeout, @handshake_timeout)
      )
      |> SIP.Transport.Handshake.validate!()

    preauth_timeout = SIP.Transport.PreAuth.configured(:tls_preauth_timeout, opts)
    :ok = SIP.Transport.PreAuth.validate_deadlines!(handshake_timeout, preauth_timeout)

    certfile =
      Keyword.get(
        opts,
        :certfile,
        Application.get_env(:elixip2, :tls_certfile, @default_certfile)
      )

    keyfile =
      Keyword.get(opts, :keyfile, Application.get_env(:elixip2, :tls_keyfile, @default_keyfile))

    bind_addr = wildcard_of(addr, family)

    # listen/2 binds passive and with SO_REUSEADDR on its own. No `version:`: the
    # bind address carries its family, and `:all` still binds 0.0.0.0 (see
    # SIP.Transport.TCPListener, and docs/design/DESIGN-SIPSTACK.md, "Addressing").
    ssl_opts =
      [
        packet: :raw,
        local: [address: bind_addr],
        cert: [path: certfile],
        key: [path: keyfile],
        versions: [:"tlsv1.2", :"tlsv1.3"]
      ] ++ v6only_opt(family)

    case localip && Socket.SSL.listen(port, ssl_opts) do
      {:ok, listen_socket} ->
        {_bound_ip, actual_port} = Socket.local!(listen_socket)
        listener_pid = self()
        Task.start_link(fn -> accept_loop(listen_socket, listener_pid) end)

        Logger.info(
          module: __MODULE__,
          message: "TLS listener started on #{SIP.NetUtils.sip_host(localip)}:#{actual_port}"
        )

        state = %{
          localip: localip,
          localport: actual_port,
          socket: listen_socket,
          upperlayer: nil,
          max_connections: max_conn,
          handshake_timeout: handshake_timeout,
          preauth_timeout: preauth_timeout,
          connections: %{},
          pending: MapSet.new(),
          activating: MapSet.new(),
          pending_upperlayer: %{}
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
          message: "Failed to bind TLS socket on port #{port}: #{inspect(reason)}"
        )

        {:stop, reason}
    end
  end

  @impl true
  def handle_call({:setupperlayer, ul}, _from, state)
      when is_pid(ul) or is_function(ul, 2) or is_nil(ul) do
    pending_upperlayer =
      Enum.reduce(state.connections, state.pending_upperlayer, fn {_ref, {_ip, _port, pid}},
                                                                  acc ->
        if MapSet.member?(state.pending, pid) do
          # The transport is inside its handshake callback and cannot answer a
          # call. Apply the latest upper layer when it reports ready instead.
          Map.put(acc, pid, ul)
        else
          SIP.Transport.safe_call(pid, {:setupperlayer, ul})
          acc
        end
      end)

    {:reply, :ok, %{state | upperlayer: ul, pending_upperlayer: pending_upperlayer}}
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
        if MapSet.member?(state.pending, pid) or MapSet.member?(state.activating, pid) do
          {:reply, :transporterror, state}
        else
          result = SIP.Transport.safe_call(pid, {:sendmsg, msg, dest_ip, dest_port})
          {:reply, result, state}
        end
    end
  end

  # Called synchronously by the accept Task, which owns the raw socket.
  # Returns {:ok, conn_pid} on success or :rejected when the limit is reached.
  def handle_call({:spawn_connection, ssl_socket}, _from, state) do
    if map_size(state.connections) >= state.max_connections do
      Logger.warning(
        module: __MODULE__,
        message:
          "TLS connection limit (#{state.max_connections}) reached — rejecting inbound connection"
      )

      # HIGH-03: pending handshakes count in the cap, so a slowloris pre-handshake
      # is refused here too. peer_of/1 reads a transport-accept socket.
      {peer_ip, peer_port} = SIP.Transport.ImplHelpers.peer_of(ssl_socket)

      SIP.Transport.ImplHelpers.report_incident(
        :transport_error,
        "TLS",
        peer_ip,
        peer_port,
        :max_connections
      )

      {:reply, :rejected, state}
    else
      {peer_ip, peer_port} = SIP.Transport.ImplHelpers.peer_of(ssl_socket)

      options = [listener_pid: self(), upperlayer: state.upperlayer]

      case GenServer.start_link(
             SIP.Transport.TLS,
             {:handshake, ssl_socket, state.localip, state.localport, peer_ip, peer_port,
              state.handshake_timeout, state.preauth_timeout, options}
           ) do
        {:ok, conn_pid} ->
          ref = Process.monitor(conn_pid)
          connections = Map.put(state.connections, ref, {peer_ip, peer_port, conn_pid})
          pending = MapSet.put(state.pending, conn_pid)

          Logger.debug(
            module: __MODULE__,
            message: "Accepted TLS connection from #{inspect({peer_ip, peer_port})}"
          )

          {:reply, {:ok, conn_pid}, %{state | connections: connections, pending: pending}}

        {:error, reason} ->
          Logger.error(
            module: __MODULE__,
            message: "Failed to start TLS connection handler: #{inspect(reason)}"
          )

          {:reply, :rejected, state}
      end
    end
  end

  @impl true
  def handle_call({:prepare_activation, pid}, _from, state) do
    if MapSet.member?(state.pending, pid) do
      upperlayer =
        case Map.fetch(state.pending_upperlayer, pid) do
          {:ok, ul} -> ul
          :error -> state.upperlayer
        end

      {:reply, {:ok, upperlayer},
       %{
         state
         | pending: MapSet.delete(state.pending, pid),
           activating: MapSet.put(state.activating, pid),
           pending_upperlayer: Map.delete(state.pending_upperlayer, pid)
       }}
    else
      {:reply, {:error, :not_pending}, state}
    end
  end

  @impl true
  def handle_cast({:connection_ready, pid}, state) do
    {:noreply,
     %{
       state
       | pending: MapSet.delete(state.pending, pid),
         activating: MapSet.delete(state.activating, pid),
         pending_upperlayer: Map.delete(state.pending_upperlayer, pid)
     }}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    connections = Map.delete(state.connections, ref)

    {:noreply,
     %{
       state
       | connections: connections,
         pending: MapSet.delete(state.pending, pid),
         activating: MapSet.delete(state.activating, pid),
         pending_upperlayer: Map.delete(state.pending_upperlayer, pid)
     }}
  end

  @impl true
  def terminate(_reason, state) do
    Socket.close(state.socket)
    SIP.Transport.ImplHelpers.stop_listener_connections(state)
  end

  # ---- Private helpers ------------------------------------------------------

  # The accept loop registers the raw socket and transfers its ownership. The
  # connection GenServer performs the handshake, so a slow peer cannot stop accepts.
  defp accept_loop(listen_socket, listener_pid) do
    case Socket.SSL.transport_accept(listen_socket) do
      {:ok, tls_transport_socket} ->
        case GenServer.call(listener_pid, {:spawn_connection, tls_transport_socket}) do
          {:ok, conn_pid} ->
            case Socket.SSL.process(tls_transport_socket, conn_pid) do
              :ok ->
                GenServer.cast(conn_pid, :activate_socket)

              error ->
                Logger.warning(
                  module: __MODULE__,
                  message: "TLS controlling_process failed: #{inspect(error)}"
                )

                SIP.Transport.ImplHelpers.close_transport_accept_socket(tls_transport_socket)

                try do
                  GenServer.stop(conn_pid)
                catch
                  :exit, _ -> :ok
                end
            end

          :rejected ->
            # The accept Task still owns the raw socket and closes it after the call.
            SIP.Transport.ImplHelpers.close_transport_accept_socket(tls_transport_socket)
        end

        accept_loop(listen_socket, listener_pid)

      {:error, :closed} ->
        :ok

      {:error, reason} ->
        Logger.warning(module: __MODULE__, message: "TLS accept error: #{inspect(reason)}")
        accept_loop(listen_socket, listener_pid)
    end
  end

  # `:all` is every interface **of this listener's family**. It was the IPv4
  # wildcard whatever the family, so a listener told :ipv6 resolved an IPv6
  # address for its Via and its Contact and then bound an IPv4 socket.
  defp wildcard_of(:all, :ipv6), do: {0, 0, 0, 0, 0, 0, 0, 0}
  defp wildcard_of(:all, _family), do: {0, 0, 0, 0}
  defp wildcard_of(addr, _family), do: addr

  # Why the two families need it to share a port: see SIP.Transport.TCPListener.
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
