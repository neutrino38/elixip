defmodule SIP.Transport.TLS do
  @moduledoc """
  TLS transport layer for SIP — outbound client connections and inbound
  connections accepted by SIP.Transport.TLSListener.
  """
  alias SIP.NetUtils
  use GenServer
  require Logger
  require Socket.SSL
  require SIP.Transport.ImplHelpers

  @transport_str "tls"
  def transport_str, do: @transport_str

  @spec is_reliable() :: boolean()
  def is_reliable, do: true

  # Outbound connection — opens the TLS socket via Socket.SSL.
  @impl true
  def init({dest_ip, dest_port}), do: init({dest_ip, dest_port, nil})

  def init({dest_ip, dest_port, domain}) do
    initial_state = %{
      t_isreliable: true,
      upperlayer: nil,
      destip: dest_ip,
      destport: dest_port,
      destdomain: domain,
      buffer: %SIP.Transport.Depack{}
    }

    try do
      state = SIP.Transport.ImplHelpers.connect(initial_state, :tls)
      {:ok, state}
    rescue
      err in Socket.Error ->
        dest_ip_str = if is_tuple(dest_ip), do: NetUtils.ip2string(dest_ip), else: dest_ip

        Logger.info(
          module: __MODULE__,
          dest: "#{dest_ip_str}:#{dest_port}",
          message:
            "Failed to connect socket: #{err.message}" <>
              SIP.Transport.ImplHelpers.connect_failure_hint()
        )

        # HIGH-04: a refused certificate or hostname is the peer failing the
        # verification the connection now requires — what a MITM or a hijacked
        # destination looks like from here. Refused/timeout connects are the
        # peer being down, and stay out of the security log.
        if tls_verification_failure?(err) do
          SIP.Transport.ImplHelpers.report_incident(
            :transport_error,
            "TLS",
            dest_ip,
            dest_port,
            :tls_verify
          )
        end

        {:stop, :cnxerror}
    end
  end

  # Inbound connection — TLS socket already handshaked and owned by this process.
  def init({:inbound, ssl_socket, localip, localport, peer_ip, peer_port}) do
    state = inbound_state(ssl_socket, localip, localport, peer_ip, peer_port)
    {:ok, SIP.Transport.PreAuth.start(state, :tls_preauth_timeout)}
  end

  # Inbound connection whose TLS handshake still has to run in this process.
  def init(
        {:handshake, ssl_socket, localip, localport, peer_ip, peer_port, handshake_timeout,
         preauth_timeout}
      ) do
    init(
      {:handshake, ssl_socket, localip, localport, peer_ip, peer_port, handshake_timeout,
       preauth_timeout, []}
    )
  end

  def init(
        {:handshake, ssl_socket, localip, localport, peer_ip, peer_port, handshake_timeout,
         preauth_timeout, options}
      )
      when is_list(options) do
    state =
      ssl_socket
      |> inbound_state(localip, localport, peer_ip, peer_port)
      |> Map.put(:handshake_deadline, SIP.Transport.Handshake.deadline(handshake_timeout))
      |> Map.put(:preauth_timeout, preauth_timeout)
      |> Map.put(:listener_pid, Keyword.get(options, :listener_pid))
      |> Map.put(:upperlayer, Keyword.get(options, :upperlayer))

    {:ok, SIP.Transport.PreAuth.start(state, :tls_preauth_timeout)}
  end

  defp inbound_state(ssl_socket, localip, localport, peer_ip, peer_port) do
    %{
      t_isreliable: true,
      ready: false,
      upperlayer: nil,
      destip: peer_ip,
      destport: peer_port,
      buffer: %SIP.Transport.Depack{},
      socket: ssl_socket,
      localip: localip,
      localport: localport
    }
  end

  # Set the upper layer handler for transactions to process.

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
      "TLS: Message sent to #{destipstr}:#{state.destport} ---->\r\n" <>
        SIPMsg.loggable(msgstr) <> "\r\n-----------------"
    end)

    case Socket.Stream.send(state.socket, msgstr) do
      :ok ->
        {:reply, :ok, state}

      {:error, reason} ->
        Logger.debug("TLS: failed to send message. Error: #{reason}")
        {:reply, :transporterror, state}
    end
  end

  # Socket.Error keeps only the formatted message, not the raw reason, so the
  # certificate family is recognized by it: every TLS alert the verifier emits
  # (bad/unknown/expired certificate, unknown CA, hostname check) carries one of
  # these words, and no transport-level refusal (econnrefused, timeout, …) does.
  defp tls_verification_failure?(%Socket.Error{message: message}) do
    message = message || ""
    message =~ ~r/certificate|unknown ca|hostname_check/i
  end

  # Activates the socket once the accept Task has transferred ownership.
  # Only meaningful for inbound connections; outbound sockets are already active.
  @impl true
  def handle_cast(:activate_socket, %{handshake_deadline: deadline} = state) do
    case SIP.Transport.Handshake.tls_handshake(state.socket, deadline) do
      {:ok, ssl_socket} ->
        case SIP.Transport.ImplHelpers.prepare_activation(state) do
          {:ok, state} ->
            # The listener supplied the latest upper layer before any socket
            # message can be delivered to this process.
            Socket.SSL.options(ssl_socket, mode: :active)

            state =
              %{state | socket: ssl_socket}
              |> Map.delete(:handshake_deadline)
              |> Map.put(:ready, true)
              |> SIP.Transport.ImplHelpers.connection_ready()

            {:noreply, state}

          {:error, reason} ->
            handshake_failed(state, reason, :listener_activation)
        end

      {:error, reason} ->
        handshake_failed(state, reason, :tls_handshake)
    end
  end

  def handle_cast(:activate_socket, state) do
    Socket.SSL.options(state.socket, mode: :active)
    {:noreply, Map.put(state, :ready, true)}
  end

  def handle_cast(:authenticated, state) do
    {:noreply, SIP.Transport.PreAuth.authenticated(state)}
  end

  defp handshake_failed(state, reason, stage) do
    Logger.warning(
      module: __MODULE__,
      message:
        "TLS #{stage} failed with #{inspect(state.destip)}:#{state.destport}: #{inspect(reason)}"
    )

    SIP.Transport.ImplHelpers.report_incident(
      :transport_error,
      "TLS",
      state.destip,
      state.destport,
      stage
    )

    {:stop, :normal, state}
  end

  def handle_info({:preauth_timeout, _token} = message, state) do
    if SIP.Transport.PreAuth.timeout?(state, message) do
      Logger.warning(
        module: __MODULE__,
        message: "TLS pre-auth deadline expired for #{inspect(state.destip)}:#{state.destport}"
      )

      # HIGH-03: same slot-hold as TCP, one TLS handshake later.
      SIP.Transport.ImplHelpers.report_incident(
        :transport_error,
        "TLS",
        state.destip,
        state.destport,
        :preauth_timeout
      )

      {:stop, :normal, state}
    else
      {:noreply, state}
    end
  end

  # Handle data reception.
  @impl true
  def handle_info({:ssl, socket, data}, state) do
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
              "TLS",
              state.destip,
              state.destport,
              :garbage
            )

          :msg ->
            SIP.Transport.ImplHelpers.process_incoming_message(
              state,
              msg,
              "TLS",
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
              "TLS",
              state.destip,
              state.destport
            )

          :bad_frame ->
            SIP.Transport.ImplHelpers.refuse_and_close(
              state,
              400,
              msg,
              "TLS",
              state.destip,
              state.destport
            )
        end
      end)

    {:noreply, %{state | buffer: buf}}
  end

  def handle_info({:ssl_closed, _socket}, state) do
    Logger.debug(
      module: __MODULE__,
      message: "TLS connection closed, stopping transport instance"
    )

    {:stop, :normal, state}
  end

  def handle_info({:ssl_error, _socket, reason}, state) do
    Logger.info(
      module: __MODULE__,
      dest: "#{SIP.NetUtils.ip2string(state.destip)}:#{state.destport}",
      message: "TLS connection failed: #{inspect(reason)}, stopping transport instance"
    )

    {:stop, :normal, state}
  end

  # See SIP.Transport.TCP.terminate/2: announced here so a crash says as much as
  # a clean close (design §14.4, R4).
  @impl true
  def terminate(_reason, state) do
    SIP.Transport.ImplHelpers.notify_transport_down(__MODULE__, state)

    cond do
      is_nil(state.socket) ->
        :ok

      Map.has_key?(state, :handshake_deadline) ->
        SIP.Transport.ImplHelpers.close_transport_accept_socket(state.socket)

      true ->
        Socket.close(state.socket)
    end
  end
end
