defmodule Kelix.Mod.Queuemetrics.ExporterTest do
  @moduledoc """
  The exporter of lot Q1 (acd-queuemetric.md), against a recording sink: the
  lines are pushed in order, one send waiting for the previous answer, a line
  is acked only when the sink accepted it, a failure retries the SAME line
  with a capped exponential backoff, and the alarm rises after `alarm_after`
  consecutive failures and clears on recovery.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias Kelix.Mod.Queuemetrics.{Exporter, Outbox}

  # The recording sink: sends every pushed line to the test, and fails the
  # first `fail_times` pushes of each line it is configured to fail.
  defmodule RecordingSink do
    @behaviour Kelix.Mod.Queuemetrics.Sink

    @impl Kelix.Mod.Queuemetrics.Sink
    def init(config) do
      {:ok, %{test: Keyword.fetch!(config, :test), fail_times: Keyword.get(config, :fail_times, 0), failures: 0}}
    end

    @impl Kelix.Mod.Queuemetrics.Sink
    def push(line, state) do
      send(state.test, {:qm_push_attempt, line})

      if state.failures < state.fail_times do
        {:error, :queue_metrics_down, %{state | failures: state.failures + 1}}
      else
        send(state.test, {:qm_pushed, line})
        {:ok, state}
      end
    end
  end

  setup do
    start_supervised!({Outbox, buffer_max: 100})
    :ok
  end

  defp start_exporter(opts \\ []) do
    start_supervised!(
      {Exporter,
       [
         sink: RecordingSink,
         config: [test: self()] ++ Keyword.get(opts, :sink_opts, []),
         retry_ms: 20,
         retry_max_ms: 80,
         alarm_after: Keyword.get(opts, :alarm_after, 3),
         idle_ms: 20
       ]}
    )

    :ok
  end

  test "the lines are pushed in order and acked as the sink accepts them" do
    start_exporter()

    Outbox.push("l1")
    Outbox.push("l2")
    Outbox.push("l3")

    assert_receive {:qm_pushed, "l1"}, 1_000
    assert_receive {:qm_pushed, "l2"}, 1_000
    assert_receive {:qm_pushed, "l3"}, 1_000

    assert until!(fn -> Outbox.status().depth == 0 end)
    assert Outbox.status().hwm == 2

    status = Exporter.status()
    assert status.failures == 0
    refute status.alarm
    assert status.last_send.seq == 2
  end

  test "a failure retries the SAME line, and only an accepted line is acked" do
    start_exporter(sink_opts: [fail_times: 2])

    Outbox.push("l1")
    Outbox.push("l2")

    # l1 is attempted three times (two failures, then accepted) before l2
    assert_receive {:qm_push_attempt, "l1"}, 1_000
    assert_receive {:qm_push_attempt, "l1"}, 1_000
    assert_receive {:qm_push_attempt, "l1"}, 1_000
    assert_receive {:qm_pushed, "l1"}, 1_000
    assert_receive {:qm_pushed, "l2"}, 1_000

    assert until!(fn -> Outbox.status().depth == 0 end)
    assert Exporter.status().failures == 0
  end

  test "the alarm rises after alarm_after consecutive failures and clears on recovery" do
    start_exporter(sink_opts: [fail_times: 5], alarm_after: 3)

    Outbox.push("l1")

    assert until!(fn -> Exporter.status().alarm end, 2_000)
    assert Exporter.status().failures >= 3
    assert Exporter.status().last_error.reason == ":queue_metrics_down"
    # nothing was acked: the line is still the head
    assert Outbox.status().depth == 1
    assert Outbox.status().hwm == -1

    # the sink recovers (fail_times exhausted): the line goes through and the
    # alarm clears
    assert_receive {:qm_pushed, "l1"}, 2_000
    assert until!(fn -> not Exporter.status().alarm end, 2_000)
    assert until!(fn -> Outbox.status().depth == 0 end)
  end

  test "the backoff is capped: a failing line is retried without flooding" do
    start_exporter(sink_opts: [fail_times: 100], alarm_after: 100)

    Outbox.push("l1")

    # retry_ms 20, cap 80: in 500 ms a capped backoff attempts far fewer times
    # than a flat 20 ms retry would (25)
    Process.sleep(500)
    attempts = count_attempts()
    assert attempts < 25
    assert attempts >= 2
  end

  defp count_attempts do
    receive do
      {:qm_push_attempt, _} -> 1 + count_attempts()
    after
      0 -> 0
    end
  end
end
