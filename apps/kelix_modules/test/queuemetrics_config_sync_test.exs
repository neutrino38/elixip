defmodule Kelix.Mod.Queuemetrics.ConfigSyncTest do
  @moduledoc """
  The configuration mirror of lot Q4 (acd-queuemetric.md), against a mocked
  QueueMetrics (the HTTP layer is injected): queues and agents are created /
  updated under the same identities the event lines use, a change is re-pushed
  and an unchanged entity is not, a failure is retried at the next interval,
  and `sync_mapped_only` makes the mapping tables the authority — an unmapped
  entity alarms once and is skipped, never created wild.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queuemetrics
  alias Kelix.Mod.Queuemetrics.ConfigSync

  @domain "qm.example"
  @acd_domain "acd.qm.example"
  @support {@acd_domain, "support"}

  @requests :kelix_qm_cfg_requests
  @reply :kelix_qm_cfg_reply

  # The event-line sink is not what this suite tests: a no-op.
  defmodule NullSink do
    @behaviour Kelix.Mod.Queuemetrics.Sink

    @impl Kelix.Mod.Queuemetrics.Sink
    def init(_config), do: {:ok, nil}

    @impl Kelix.Mod.Queuemetrics.Sink
    def push(_line, state), do: {:ok, state}
  end

  defp aor(user), do: "#{user}@#{@domain}"

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-qm-cfg-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    # the mocked QueueMetrics: every request is recorded in a public ETS
    # table, and the reply is read from another — both shared with the
    # ConfigSync process, which runs the transport
    :ets.new(@requests, [:named_table, :public, :bag])
    :ets.new(@reply, [:named_table, :public, :set])
    :ets.insert(@reply, {:reply, {:ok, 200}})

    on_exit(fn ->
      try do
        :ets.delete(@requests)
        :ets.delete(@reply)
      catch
        :error, _ -> :ok
      end
    end)

    :ok
  end

  defp start_module(extra \\ %{}) do
    test = self()

    transport =
      fn url, _headers, body ->
        :ets.insert(@requests, {System.unique_integer([:positive]), url, body})
        [{:reply, reply}] = :ets.lookup(@reply, :reply)
        reply
      end

    config =
      Map.merge(
        %{
          "url" => "https://qm.example.com/queuemetrics",
          "user" => "robot",
          "password" => "secret",
          "config_sync" => true,
          "sync_interval_ms" => 50,
          "sink" => "Elixir.Kelix.Mod.Queuemetrics.ConfigSyncTest.NullSink",
          test_pid: test,
          transport: transport
        },
        extra
      )

    start_supervised!(Queuemetrics.child_spec(:queuemetrics, config))
    :ok
  end

  defp create(slug, extra \\ %{}) do
    {:ok, _} =
      Queue.handle_control("create", Map.merge(%{"domain" => @acd_domain, "slug" => slug}, extra))
  end

  defp add_member(key, aor) do
    {_domain, slug} = key

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => slug,
        "aor" => aor
      })
  end

  # Every request pushed so far, as decoded JSON entities.
  defp pushed_entities do
    @requests
    |> :ets.tab2list()
    |> Enum.map(fn {_n, url, body} ->
      assert url =~ "/jsonEditorApi.do"
      Jason.decode!(body)
    end)
  end

  defp reply!(reply), do: :ets.insert(@reply, {:reply, reply})

  test "queues and agents are pushed under the same identities the event lines use" do
    start_module()
    create("support")
    add_member(@support, aor("bob"))

    assert until!(fn -> length(pushed_entities()) >= 2 end, 2_000)
    entities = pushed_entities()

    assert %{"entity" => "queue", "action" => "set", "name" => "support@acd.qm.example"} =
             Enum.find(entities, &(&1["entity"] == "queue"))

    assert %{"entity" => "agent", "action" => "set", "name" => "bob", "queues" => queues} =
             Enum.find(entities, &(&1["entity"] == "agent"))

    assert queues == ["support@acd.qm.example"]
  end

  test "the mapping tables override the pushed names" do
    start_module(%{
      "queue_map" => %{"support@acd.qm.example" => "support-qm"},
      "agent_map" => %{"bob@qm.example" => "Agent/101"}
    })

    create("support")
    add_member(@support, aor("bob"))

    assert until!(fn -> length(pushed_entities()) >= 2 end, 2_000)
    entities = pushed_entities()

    assert Enum.any?(entities, &(&1["name"] == "support-qm"))
    assert Enum.any?(entities, &(&1["name"] == "Agent/101"))
  end

  test "an unchanged entity is not re-pushed, a changed one is" do
    start_module()
    create("support")
    add_member(@support, aor("bob"))

    assert until!(fn -> length(pushed_entities()) >= 2 end, 2_000)
    before = length(pushed_entities())

    # several intervals pass with no change: nothing more is pushed
    Process.sleep(200)
    assert length(pushed_entities()) == before

    # a change: the queue is re-pushed with its new fingerprint
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "wrapup" => "10"
      })

    assert until!(fn -> length(pushed_entities()) > before end, 2_000)
  end

  test "a failed push is retried at the next interval" do
    start_module()
    reply!({:error, :econnrefused})

    create("support")
    assert until!(fn -> length(pushed_entities()) >= 1 end, 2_000)
    Process.sleep(150)
    assert ConfigSync.status().synced == 0

    # the transport recovers: the next interval pushes and tracks it
    reply!({:ok, 200})
    assert until!(fn -> ConfigSync.status().synced >= 1 end, 2_000)
  end

  test "sync_mapped_only: an unmapped entity alarms once and is never created wild" do
    start_module(%{
      "sync_mapped_only" => true,
      "queue_map" => %{"support@acd.qm.example" => "support-qm"}
    })

    create("support")
    add_member(@support, aor("bob"))
    create("sales")

    # the mapped queue is pushed; the unmapped queue and the unmapped agent
    # are not — and the alarm counts them
    assert until!(fn -> ConfigSync.status().synced >= 1 end, 2_000)
    Process.sleep(150)

    entities = pushed_entities()
    assert Enum.any?(entities, &(&1["name"] == "support-qm"))
    refute Enum.any?(entities, &(&1["name"] == "sales@acd.qm.example"))
    refute Enum.any?(entities, &(&1["entity"] == "agent"))

    assert ConfigSync.status().alarmed >= 2
  end
end
