Code.require_file("support/file_transfer_http_server.exs", __DIR__)

defmodule SIP.Test.FileTransferDownloadTest do
  @moduledoc false
  use ExUnit.Case, async: false

  alias SIP.FileTransfer
  alias SIP.Test.FileTransferHTTPServer, as: Server

  setup do
    previous_bytes = Application.fetch_env(:elixip2, :file_transfer_download_max_bytes)
    previous_timeout = Application.fetch_env(:elixip2, :file_transfer_download_timeout_ms)

    on_exit(fn ->
      case previous_bytes do
        {:ok, value} -> Application.put_env(:elixip2, :file_transfer_download_max_bytes, value)
        :error -> Application.delete_env(:elixip2, :file_transfer_download_max_bytes)
      end

      case previous_timeout do
        {:ok, value} ->
          Application.put_env(:elixip2, :file_transfer_download_timeout_ms, value)

        :error ->
          Application.delete_env(:elixip2, :file_transfer_download_timeout_ms)
      end
    end)

    :ok
  end

  setup do
    # HIGH-05: every refused bound below is a security incident — collect what
    # the downloader reports. Global sink: this module is async: false.
    SIP.Test.SecuritySink.install()
    :ok
  end

  # Tests share one process: an incident a previous test left in the mailbox
  # must not be mistaken for this one's. Only tests that assert incidents flush.
  defp clear_incidents do
    receive do
      {:incident, _} -> clear_incidents()
    after
      0 -> :ok
    end
  end

  defp start_server(handler) do
    {:ok, server} = Server.start_link(self(), handler)

    on_exit(fn ->
      if Process.alive?(server), do: GenServer.stop(server)
    end)

    server
  end

  test "an explicit HTTP URL succeeds at the exact byte limit" do
    server =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(socket, 200, [], "abcdef")
      end)

    assert FileTransfer.download(Server.url(server, "/file"), max_bytes: 6) == {:ok, "abcdef"}
    assert_receive {:http_request, ^server, "GET", "/file"}, 1_000
  end

  test "metadata and non-HTTP URLs cannot be downloaded implicitly" do
    info = %SIP.FileTransfer.Info{url: "http://127.0.0.1:1/file"}

    assert FileTransfer.download(info, []) == {:error, :invalid_download_url}
    assert FileTransfer.download("file:///etc/passwd", []) == {:error, :invalid_download_url}

    assert FileTransfer.download("http+unix:///tmp/socket", []) ==
             {:error, :invalid_download_url}

    assert_raise ArgumentError, ~r/explicit HTTP\(S\) URL/, fn ->
      SIP.Session.FileTransfer.do_download(info, :download, [])
    end
  end

  test "Content-Length above the limit is refused" do
    clear_incidents()

    server =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(socket, 200, [], "abcdef")
      end)

    assert FileTransfer.download(Server.url(server, "/large"), max_bytes: 5) ==
             {:error, :too_large}

    assert_receive {:incident, incident}, 1_000
    assert incident.type == :transport_error
    assert incident.reason == :too_large
    assert incident.src == {127, 0, 0, 1}
    assert is_integer(incident.port)
    assert incident.method == "GET"
  end

  test "the real chunk count stops a chunked body and closes the connection" do
    owner = self()

    server =
      start_server(fn server, _method, _path, socket ->
        result = Server.chunked(socket, ["abc", "def", "ghi"], 50)

        closed =
          case :gen_tcp.recv(socket, 0, 500) do
            {:error, :closed} -> true
            _ -> false
          end

        send(owner, {:chunked_closed, server, closed, result})
      end)

    assert FileTransfer.download(Server.url(server, "/chunked"), max_bytes: 5) ==
             {:error, :too_large}

    assert_receive {:chunked_closed, ^server, true, _result}, 1_500
  end

  test "the total deadline stops a slow drip and closes the connection" do
    owner = self()

    server =
      start_server(fn server, _method, _path, socket ->
        result = Server.chunked(socket, ["a", "b", "c", "d"], 80)

        closed =
          case :gen_tcp.recv(socket, 0, 500) do
            {:error, :closed} -> true
            _ -> false
          end

        send(owner, {:slow_drip_closed, server, closed, result})
      end)

    assert FileTransfer.download(Server.url(server, "/slow"),
             max_bytes: 100,
             timeout_ms: 150
           ) == {:error, :timeout}

    assert_receive {:slow_drip_closed, ^server, true, _result}, 1_500

    assert FileTransfer.download("http://127.0.0.1:1/unused", timeout_ms: 0) ==
             {:error, :invalid_timeout}
  end

  test "redirects stay disabled even when the caller requests them" do
    target =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(socket, 200, [], "secret")
      end)

    source =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(
          socket,
          302,
          [{"location", Server.url(target, "/secret")}],
          ""
        )
      end)

    assert FileTransfer.download(Server.url(source, "/redirect"),
             max_bytes: 100,
             redirect: true
           ) == {:error, {:http, 302}}

    # HIGH-05: the blocked redirect is an incident — the server tried to move
    # us and the policy refused, which is exactly the defense firing.
    assert_receive {:incident, incident}, 1_000
    assert incident.type == :transport_error
    assert incident.reason == :redirect_blocked
    assert incident.src == {127, 0, 0, 1}
    assert incident.method == "GET"

    assert_receive {:http_request, ^source, "GET", "/redirect"}, 1_000
    refute_receive {:http_request, ^target, _method, _path}, 150
  end

  test "the configured default bound is enforced and validated" do
    server =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(socket, 200, [], "abc")
      end)

    Application.put_env(:elixip2, :file_transfer_download_max_bytes, 2)

    assert FileTransfer.download(Server.url(server, "/configured"), []) ==
             {:error, :too_large}

    Application.put_env(:elixip2, :file_transfer_download_max_bytes, 0)

    assert FileTransfer.download(Server.url(server, "/invalid"), []) ==
             {:error, :invalid_max_bytes}
  end

  test "a client failure is returned without taking down the caller" do
    assert {:error, {:download_exit, _reason}} =
             FileTransfer.download("http://127.0.0.1:1/unused",
               connect_options: :invalid
             )
  end

  test "an error response is not returned as file content" do
    server =
      start_server(fn _server, _method, _path, socket ->
        Server.respond(socket, 500, [], "not a file")
      end)

    assert FileTransfer.download(Server.url(server, "/error"), max_bytes: 2) ==
             {:error, {:http, 500}}
  end

  test "kelixip and the UAS example contain no automatic download call" do
    root = Path.expand("../../..", __DIR__)

    files =
      [
        "apps/kelixip/lib",
        "apps/kelixip/scripts",
        "apps/kelix_modules/lib"
      ]
      |> Enum.flat_map(&Path.wildcard(Path.join(root, &1 <> "/**/*.{ex,exs}")))

    offenders = Enum.filter(files, &String.contains?(File.read!(&1), "download_file("))
    assert offenders == []

    scenario = File.read!(Path.join(root, "apps/elixip2/scenarios/uas_file_message.exs"))
    refute scenario =~ "download_file("
    assert scenario =~ "without download"
  end
end
