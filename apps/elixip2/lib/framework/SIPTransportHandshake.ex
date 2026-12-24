defmodule SIP.Transport.Handshake do
  @moduledoc """
  Monotonic deadlines shared by TLS and WSS inbound handshakes.

  A deadline covers the whole handshake, including every HTTP read of a WSS
  upgrade. Each operation receives only the time remaining, so peer traffic can
  never restart a fresh timeout.
  """

  @ws_magic "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  @max_line 8192
  @max_headers 100

  @doc "Validate a handshake timeout in milliseconds."
  def validate!(timeout) when is_integer(timeout) and timeout > 0, do: timeout

  def validate!(other) do
    raise ArgumentError,
          "handshake_timeout must be a positive integer, got: #{inspect(other)}"
  end

  @doc "Return the monotonic millisecond deadline for a validated timeout."
  def deadline(timeout) do
    timeout = validate!(timeout)
    System.monotonic_time(:millisecond) + timeout
  end

  @doc "Return the time left before a deadline, or `:timeout` when it has expired."
  def remaining(deadline) do
    case deadline - System.monotonic_time(:millisecond) do
      milliseconds when milliseconds > 0 -> {:ok, milliseconds}
      _expired -> {:error, :timeout}
    end
  end

  @doc "Run a TLS handshake with only the time remaining before the deadline."
  def tls_handshake(socket, deadline) do
    with {:ok, timeout} <- remaining(deadline) do
      Socket.SSL.handshake(socket, timeout: timeout)
    end
  end

  @doc "Upgrade a TLS socket to WebSocket within the same absolute deadline."
  def ws_upgrade(ssl_socket, deadline) do
    try do
      {:ok, {peer_ip, peer_port}} = :ssl.peername(ssl_socket)

      # Keep the manual upgrade: it shares our deadline, folds repeated headers,
      # compares Upgrade case-insensitively and answers only offered subprotocols.
      :ssl.setopts(ssl_socket, [{:packet, :http_bin}, {:size, @max_line}])
      {path, headers} = read_http_request(ssl_socket, nil, %{}, deadline, 0)

      ws_key = Map.get(headers, "sec-websocket-key")
      unless ws_key, do: raise("missing Sec-WebSocket-Key")

      unless String.downcase(Map.get(headers, "upgrade", "")) == "websocket",
        do: raise("not a WebSocket Upgrade request")

      accept_key = :crypto.hash(:sha, ws_key <> @ws_magic) |> Base.encode64()
      offers_sip = offered_protocols(headers) |> Enum.member?("sip")
      protocol_header = if offers_sip, do: "Sec-WebSocket-Protocol: sip\r\n", else: ""

      :ssl.setopts(ssl_socket, [{:packet, :raw}])

      with {:ok, _remaining} <- remaining(deadline) do
        case :ssl.send(
               ssl_socket,
               "HTTP/1.1 101 Switching Protocols\r\n" <>
                 "Upgrade: websocket\r\n" <>
                 "Connection: Upgrade\r\n" <>
                 "Sec-WebSocket-Accept: #{accept_key}\r\n" <>
                 "Sec-WebSocket-Version: 13\r\n" <>
                 protocol_header <> "\r\n"
             ) do
          :ok -> :ok
          {:error, reason} -> raise "WebSocket upgrade send failed: #{inspect(reason)}"
        end
      else
        {:error, reason} -> raise "WebSocket upgrade deadline expired: #{inspect(reason)}"
      end

      ws_socket = %Socket.Web{
        socket: ssl_socket,
        version: 13,
        path: path,
        key: ws_key,
        # server MUST NOT mask outgoing frames (RFC 6455 §5.1)
        mask: nil,
        protocols: if(offers_sip, do: ["sip"], else: []),
        # Bound frames and fragmented messages before socket2 allocates their payload.
        max_size: SIPMsg.max_message_size()
      }

      {:ok, ws_socket, peer_ip, peer_port}
    rescue
      e -> {:error, e}
    end
  end

  # Every recursion receives the SAME deadline. Only the remaining time is passed
  # to :ssl.recv, so a drip of headers cannot restart a fresh five-second timeout.
  defp read_http_request(ssl_socket, path, headers, deadline, count) do
    case recv(ssl_socket, deadline) do
      {:ok, {:http_request, :GET, {:abs_path, path}, _}} ->
        read_http_request(ssl_socket, to_string(path), headers, deadline, count)

      {:ok, {:http_header, _, _field, _, _value}} when count >= @max_headers ->
        raise "too many headers during WebSocket upgrade"

      {:ok, {:http_header, _, field, _, value}} ->
        key = field |> to_string() |> String.downcase()

        value =
          case Map.get(headers, key) do
            nil -> to_string(value)
            previous -> previous <> ", " <> to_string(value)
          end

        read_http_request(
          ssl_socket,
          path,
          Map.put(headers, key, value),
          deadline,
          count + 1
        )

      {:ok, :http_eoh} ->
        {path, headers}

      {:ok, other} ->
        raise "unexpected HTTP packet during WebSocket upgrade: #{inspect(other)}"

      {:error, reason} ->
        raise "HTTP read error during WebSocket upgrade: #{inspect(reason)}"
    end
  end

  defp recv(ssl_socket, deadline) do
    with {:ok, timeout} <- remaining(deadline) do
      :ssl.recv(ssl_socket, 0, timeout)
    end
  end

  defp offered_protocols(headers) do
    headers
    |> Map.get("sec-websocket-protocol", "")
    |> String.split(",")
    |> Enum.map(&(&1 |> String.trim() |> String.downcase()))
    |> Enum.reject(&(&1 == ""))
  end
end
