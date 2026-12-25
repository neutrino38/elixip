defmodule SIP.Transport.TCP do
  @moduledoc """
  TCP transport layer for SIP — outbound client connections and inbound
  connections accepted by SIP.Transport.TCPListener.
  """
  alias SIP.NetUtils
  use GenServer
  require Logger
  require Socket.TCP
  require SIP.Transport.ImplHelpers

  @transport_str "tcp"
  def transport_str, do: @transport_str

  @spec is_reliable() :: boolean()
  def is_reliable, do: true

  # Outbound connection — opens the socket.
  @impl true
  def init({dest_ip, dest_port}), do: init({dest_ip, dest_port, nil})

  def init({dest_ip, dest_port, _domain}) do
    initial_state = %{
      t_isreliable: true,
      upperlayer: nil,
      destip: dest_ip,
      destport: dest_port,
      buffer: %SIP.Transport.Depack{}
    }

    try do
      state = SIP.Transport.ImplHelpers.connect(initial_state, :tcp)
      {:ok, state}
    rescue
      err in Socket.Error ->
        dest_ip_str = if is_tuple(dest_ip), do: NetUtils.ip2string(dest_ip), else: dest_ip

        Logger.debug(
          module: __MODULE__,
          dest: "#{dest_ip_str}:#{dest_port}",
          message: "Failed to connect socket: #{err.message}"
        )

        {:stop, :cnxerror}
    end
  end

  # Inbound connection — socket already open and owned by this process.
  def init({:inbound, socket, localip, localport, peer_ip, peer_port}) do
    state = inbound_state(socket, localip, localport, peer_ip, peer_port)
    {:ok, SIP.Transport.PreAuth.start(state, :tcp_preauth_timeout)}
  end

  def init({:inbound, socket, localip, localport, peer_ip, peer_port, preauth_timeout}) do
    state =
      socket
      |> inbound_state(localip, localport, peer_ip, peer_port)
      |> Map.put(:preauth_timeout, preauth_timeout)

    {:ok, SIP.Transport.PreAuth.start(state, :tcp_preauth_timeout)}
  end

  defp inbound_state(socket, localip, localport, peer_ip, peer_port) do
    %{
      t_isreliable: true,
      ready: false,
      upperlayer: nil,
      destip: peer_ip,
      destport: peer_port,
      buffer: %SIP.Transport.Depack{},
      socket: socket,
      localip: localip,
      localport: localport
    }
  end

  # Set the upper layer handler for transactions to process

  @impl true
  def handle_call({:setupperlayer, ul_pid}, _from, state) when is_pid(ul_pid) do
    {:reply, :ok, Map.put(state, :upperlayer, ul_pid)}
  end

  def handle_call({:setupperlayer, ul_func}, _from, state) when is_function(ul_func, 2) do
    {:reply, :ok, Map.put(state, :upperlayer, ul_func)}
  end

  def handle_call({:setupperlayer, nil}, _from, state) do
    {:reply, :ok, Map.put(state, :upperlayer, nil)}
  end

  def handle_call(:getlocalipandport, _from, state) do
    {:reply, {:ok, state.localip, state.localport}, state}
  end

  def handle_call({:sendmsg, _msgstr, _destip, _destport}, _from, %{ready: false} = state) do
    {:reply, :transporterror, state}
  end

  @spec handle_call({:sendmsg, binary(), :inet.ip_address(), :inet.port_number()}, any(), map()) ::
          {:reply, :ok, map()}
  def handle_call({:sendmsg, msgstr, _destip, _dest_port}, _from, state) do
    destipstr = SIP.NetUtils.ip2string(state.destip)

    Logger.debug(fn ->
      "TCP: Message sent to #{destipstr}:#{state.destport} ---->\r\n" <>
        SIPMsg.loggable(msgstr) <> "\r\n-----------------"
    end)

    case Socket.Stream.send(state.socket, msgstr) do
      :ok ->
        {:reply, :ok, state}

      {:error, reason} ->
        Logger.debug(module: __MODULE__, message: "failed to send message. Error: #{reason}")
        {:reply, :transporterror, state}
    end
  end

  # Activates the socket once the accept Task has transferred ownership.
  # Only meaningful for inbound connections; outbound sockets are already active.
  @impl true
  def handle_cast(:activate_socket, state) do
    Socket.TCP.options(state.socket, mode: :active)
    {:noreply, Map.put(state, :ready, true)}
  end

  def handle_cast(:authenticated, state) do
    {:noreply, SIP.Transport.PreAuth.authenticated(state)}
  end

  def handle_info({:preauth_timeout, _token} = message, state) do
    if SIP.Transport.PreAuth.timeout?(state, message) do
      Logger.warning(
        module: __MODULE__,
        message: "TCP pre-auth deadline expired for #{inspect(state.destip)}:#{state.destport}"
      )

      # HIGH-03: a peer that holds a listener slot without ever authenticating
      # is an attack, and the refusal was invisible in security.log until now.
      SIP.Transport.ImplHelpers.report_incident(
        :transport_error,
        "TCP",
        state.destip,
        state.destport,
        :preauth_timeout
      )

      {:stop, :normal, state}
    else
      {:noreply, state}
    end
  end

  # Handle data reception
  @impl true
  def handle_info({:tcp, socket, data}, state) do
    buf =
      SIP.Transport.Depack.on_data_received(state.buffer, data, fn what, msg ->
        case what do
          :ping ->
            nil

          # Not SIP at all: a scanner, another protocol on our port. Nothing to
          # answer, but somebody to name.
          :garbage ->
            SIP.Transport.ImplHelpers.report_incident(
              :invalid_packet,
              "TCP",
              state.destip,
              state.destport,
              :garbage
            )

          :msg ->
            SIP.Transport.ImplHelpers.process_incoming_message(
              state,
              msg,
              "TCP",
              __MODULE__,
              socket,
              state.destip,
              state.destport
            )

          # The depacketizer refused to frame further: answer what we can out of
          # the header block it hands up, then take this connection down. It has
          # deliberately not read the octets Content-Length announced, so nothing
          # further along this stream is a message boundary any more.
          :too_large ->
            SIP.Transport.ImplHelpers.refuse_and_close(
              state,
              513,
              msg,
              "TCP",
              state.destip,
              state.destport
            )

          :bad_frame ->
            SIP.Transport.ImplHelpers.refuse_and_close(
              state,
              400,
              msg,
              "TCP",
              state.destip,
              state.destport
            )
        end
      end)

    {:noreply, %{state | buffer: buf}}
  end

  def handle_info({:tcp_closed, _socket}, state) do
    Logger.debug(module: __MODULE__, message: "Cnx disconnected. stopping transport instance")
    {:stop, :normal, state}
  end

  def handle_info({:tcp_error, _socket, reason}, state) do
    Logger.info(
      module: __MODULE__,
      dest: "#{SIP.NetUtils.ip2string(state.destip)}:#{state.destport}",
      message: "TCP connection failed: #{inspect(reason)}, stopping transport instance"
    )

    {:stop, :normal, state}
  end

  # The dialogs riding this connection are told from here rather than from the
  # close handler above, so that a transport dying of a CRASH says as much as one
  # closing cleanly (design §14.4, R4).
  @impl true
  def terminate(_reason, state) do
    SIP.Transport.ImplHelpers.notify_transport_down(__MODULE__, state)

    if not is_nil(state.socket) do
      Socket.close(state.socket)
    end
  end
end
