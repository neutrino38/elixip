defmodule SIP.Test.FileTransferHTTPServer do
  @moduledoc false
  use GenServer

  def start_link(owner, handler), do: GenServer.start_link(__MODULE__, {owner, handler})

  def url(server, path) do
    GenServer.call(server, :url) <> path
  end

  def respond(socket, status, headers, body) do
    reason = %{200 => "OK", 302 => "Found", 500 => "Internal Server Error"}[status] || "Status"

    headers =
      [
        {"content-length", Integer.to_string(byte_size(body))},
        {"connection", "close"}
        | headers
      ]

    head = [
      "HTTP/1.1 ",
      Integer.to_string(status),
      " ",
      reason,
      "\r\n",
      Enum.map(headers, fn {name, value} -> [name, ": ", value, "\r\n"] end),
      "\r\n"
    ]

    :gen_tcp.send(socket, [head, body])
  end

  def chunked(socket, chunks, delay_ms \\ 0) do
    with :ok <-
           :gen_tcp.send(
             socket,
             "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
           ) do
      result =
        Enum.reduce_while(chunks, :ok, fn chunk, :ok ->
          case :gen_tcp.send(socket, [
                 Integer.to_string(byte_size(chunk), 16),
                 "\r\n",
                 chunk,
                 "\r\n"
               ]) do
            :ok ->
              if delay_ms > 0, do: Process.sleep(delay_ms)
              {:cont, :ok}

            {:error, _reason} = error ->
              {:halt, error}
          end
        end)

      case result do
        :ok -> :gen_tcp.send(socket, "0\r\n\r\n")
        {:error, _reason} = error -> error
      end
    end
  end

  @impl true
  def init({owner, handler}) do
    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, {_address, port}} = :inet.sockname(listener)
    server = self()
    acceptor = spawn_link(fn -> accept_loop(listener, server, owner, handler) end)
    {:ok, %{listener: listener, port: port, acceptor: acceptor}}
  end

  @impl true
  def handle_call(:url, _from, state) do
    {:reply, "http://127.0.0.1:#{state.port}", state}
  end

  @impl true
  def terminate(_reason, state) do
    Process.exit(state.acceptor, :kill)
    :gen_tcp.close(state.listener)
    :ok
  end

  defp accept_loop(listener, server, owner, handler) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        spawn_link(fn -> serve(socket, server, owner, handler) end)
        accept_loop(listener, server, owner, handler)

      {:error, :closed} ->
        :ok

      {:error, reason} ->
        send(owner, {:http_server_accept_error, server, reason})
        Process.sleep(10)
        accept_loop(listener, server, owner, handler)
    end
  end

  defp serve(socket, server, owner, handler) do
    try do
      case recv_request(socket, "") do
        {:ok, method, path} ->
          send(owner, {:http_request, server, method, path})
          handler.(server, method, path, socket)

        {:error, reason} ->
          send(owner, {:http_server_request_error, server, reason})
      end
    rescue
      error -> send(owner, {:http_server_error, server, error, __STACKTRACE__})
    catch
      kind, reason -> send(owner, {:http_server_error, server, {kind, reason}, __STACKTRACE__})
    after
      :gen_tcp.close(socket)
    end
  end

  defp recv_request(_socket, buffer) when byte_size(buffer) > 16_384,
    do: {:error, :headers_too_large}

  defp recv_request(socket, buffer) do
    case :binary.match(buffer, "\r\n\r\n") do
      {position, 4} ->
        head = binary_part(buffer, 0, position)

        case head |> String.split("\r\n") |> hd() |> String.split(" ") do
          [method, path, _version] -> {:ok, method, path}
          _ -> {:error, :invalid_request_line}
        end

      :nomatch ->
        case :gen_tcp.recv(socket, 0, 2_000) do
          {:ok, data} -> recv_request(socket, buffer <> data)
          {:error, reason} -> {:error, reason}
        end
    end
  end
end
