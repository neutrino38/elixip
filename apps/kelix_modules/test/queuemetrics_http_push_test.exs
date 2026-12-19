defmodule Kelix.Mod.Queuemetrics.HttpPushTest do
  @moduledoc """
  The reference sink of lot Q1 (acd-queuemetric.md): the exact HTTP request
  the Uniloader-style contract produces — URL, basic auth, partition token,
  one line per POST — and the answer mapping (2xx accepted, anything else
  retried by the exporter). The HTTP layer is injected, so no QueueMetrics is
  needed; the contract itself is point ouvert 1, pending Q0.
  """
  use ExUnit.Case, async: true

  alias Kelix.Mod.Queuemetrics.Sink.HttpPush

  @config %{
    "url" => "https://qm.example.com/queuemetrics/",
    "user" => "robot",
    "password" => "s3cret",
    "token" => "part 1"
  }

  defp transport_reply(reply) do
    fn url, headers, body ->
      send(self(), {:request, url, headers, body})
      reply
    end
  end

  test "init refuses a config without url, user or password" do
    assert {:error, _} = HttpPush.init(%{"user" => "robot", "password" => "x"})
    assert {:error, _} = HttpPush.init(%{"url" => "http://x", "password" => "x"})
    assert {:error, _} = HttpPush.init(%{"url" => "http://x", "user" => "robot"})
  end

  test "push POSTs the line to jsonQLoaderApi.do with basic auth and the partition token" do
    transport = transport_reply({:ok, 200})
    assert {:ok, state} = HttpPush.init(Map.put(@config, :transport, transport))

    assert {:ok, _state} = HttpPush.push("1700000000|c-1|support@acd.example.com||ENTERQUEUE|||", state)

    assert_receive {:request, url, headers, body}
    assert url == "https://qm.example.com/queuemetrics/jsonQLoaderApi.do?token=part+1"
    assert {~c"authorization", auth} = List.keyfind(headers, ~c"authorization", 0)
    assert auth == String.to_charlist("Basic " <> Base.encode64("robot:s3cret"))
    assert body == "1700000000|c-1|support@acd.example.com||ENTERQUEUE|||\n"
  end

  test "the trailing slash of the base url does not double" do
    transport = transport_reply({:ok, 200})
    assert {:ok, state} = HttpPush.init(Map.put(@config, :transport, transport))
    assert {:ok, _} = HttpPush.push("l", state)
    assert_receive {:request, url, _headers, _body}
    refute url =~ "//jsonQLoaderApi"
  end

  test "without a token the query string is absent" do
    transport = transport_reply({:ok, 200})

    config = @config |> Map.delete("token") |> Map.put(:transport, transport)
    assert {:ok, state} = HttpPush.init(config)
    assert {:ok, _} = HttpPush.push("l", state)
    assert_receive {:request, url, _headers, _body}
    assert url == "https://qm.example.com/queuemetrics/jsonQLoaderApi.do"
  end

  test "a non-2xx answer is an error the exporter will retry" do
    transport = transport_reply({:ok, 500})
    assert {:ok, state} = HttpPush.init(Map.put(@config, :transport, transport))
    assert {:error, {:http_error, 500}, _state} = HttpPush.push("l", state)

    transport = transport_reply({:error, :econnrefused})
    assert {:ok, state} = HttpPush.init(Map.put(@config, :transport, transport))
    assert {:error, :econnrefused, _state} = HttpPush.push("l", state)
  end
end
