defmodule SIP.Test.TLSWSSIdentityTest do
  @moduledoc """
  Real WSS upgrade proof for the two names that must not be confused: the TLS
  reference identity (SNI/hostname verification) and the HTTP Host header.
  """
  use ExUnit.Case, async: false

  alias SIP.Transport.ImplHelpers

  @loopback {127, 0, 0, 1}
  @moduletag :needs_pki

  setup do
    SIP.Test.AppEnv.preserve([:tls_verify, :tls_cacertfile])
    Application.put_env(:elixip2, :tls_verify, true)
    pki = Elixip.Test.PKI.paths()
    Application.put_env(:elixip2, :tls_cacertfile, pki.ca)
    {:ok, pki: pki}
  end

  defp recv_headers(socket, acc \\ "") do
    if String.contains?(acc, "\r\n\r\n") do
      {:ok, acc}
    else
      case :ssl.recv(socket, 0, 2_000) do
        {:ok, data} when byte_size(acc <> data) <= 16_384 ->
          recv_headers(socket, acc <> data)

        {:ok, _too_large} ->
          {:error, :too_large}

        error ->
          error
      end
    end
  end

  defp header(request, name) do
    request
    |> String.split("\r\n")
    |> Enum.find_value(fn line ->
      case String.split(line, ":", parts: 2) do
        [key, value] ->
          if String.downcase(key) == String.downcase(name), do: String.trim(value)

        _ ->
          nil
      end
    end)
  end

  defp start_wss_server(pki) do
    test = self()

    sni_fun = fn hostname ->
      send(test, {:wss_sni, to_string(hostname)})
      :undefined
    end

    {:ok, listener} =
      :ssl.listen(0, [
        :binary,
        {:active, false},
        {:reuseaddr, true},
        {:ip, @loopback},
        {:certfile, pki.server_cert},
        {:keyfile, pki.server_key},
        {:versions, [:"tlsv1.2"]},
        {:sni_fun, sni_fun}
      ])

    {:ok, {_ip, port}} = :ssl.sockname(listener)

    server =
      spawn(fn ->
        result =
          with {:ok, transport} <- :ssl.transport_accept(listener, 3_000),
               {:ok, socket} <- :ssl.handshake(transport, 3_000),
               {:ok, request} <- recv_headers(socket) do
            send(test, {:wss_request, request})
            key = header(request, "sec-websocket-key")

            accept =
              :crypto.hash(:sha, key <> "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
              |> :base64.encode()

            response =
              "HTTP/1.1 101 Switching Protocols\r\n" <>
                "Upgrade: websocket\r\n" <>
                "Connection: Upgrade\r\n" <>
                "Sec-WebSocket-Accept: #{accept}\r\n" <>
                "Sec-WebSocket-Protocol: sip\r\n\r\n"

            with :ok <- :ssl.send(socket, response) do
              send(test, {:wss_server_socket, self(), socket})
              Process.sleep(5_000)
            end
          end

        send(test, {:wss_server_result, result})
      end)

    on_exit(fn ->
      :ssl.close(listener)
      if Process.alive?(server), do: Process.exit(server, :kill)
    end)

    {port, server}
  end

  test "the upgrade carries the expected SNI and HTTP Host", %{pki: pki} do
    {port, _server} = start_wss_server(pki)

    state =
      ImplHelpers.connect(
        %{destip: "localhost", destport: port, destdomain: {:dns, "localhost"}},
        :wss,
        2_000
      )

    on_exit(fn -> Socket.Web.abort(state.socket) end)

    assert_receive {:wss_sni, "localhost"}, 2_000
    assert_receive {:wss_request, request}, 2_000
    assert header(request, "host") == "localhost:#{port}"
    assert header(request, "upgrade") == "websocket"
    assert_receive {:wss_server_socket, _pid, _socket}, 2_000
  end
end
