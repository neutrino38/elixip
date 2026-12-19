defmodule Kelix.Mod.Queuemetrics.OutboxTest do
  @moduledoc """
  The bounded outbox of lot Q1 (acd-queuemetric.md): order preserved, ack
  advances the high-water mark, saturation spills to the file (never a silent
  loss) or drops loudly without one, and a restart replays the spill.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias Kelix.Mod.Queuemetrics.Outbox

  setup do
    path = Path.join(System.tmp_dir!(), "kelix-qm-outbox-#{System.unique_integer([:positive])}.outbox")
    on_exit(fn -> File.rm_rf!(path) end)
    %{spill: path}
  end

  defp start_outbox(opts) do
    start_supervised!({Outbox, opts})
    :ok
  end

  test "entries come out in order and ack advances the high-water mark" do
    start_outbox(buffer_max: 10)

    Outbox.push("l1")
    Outbox.push("l2")
    assert until!(fn -> Outbox.status().depth == 2 end)

    assert {:ok, {0, "l1"}} = Outbox.peek()
    assert :ok = Outbox.ack(0)
    assert {:ok, {1, "l2"}} = Outbox.peek()
    assert :ok = Outbox.ack(1)
    assert :empty = Outbox.peek()

    status = Outbox.status()
    assert status.hwm == 1
    assert status.depth == 0
    assert status.dropped == 0
  end

  test "an ack that is not the head is ignored, the order is not corrupted" do
    start_outbox(buffer_max: 10)

    Outbox.push("l1")
    Outbox.push("l2")
    assert until!(fn -> Outbox.status().depth == 2 end)

    assert :ok = Outbox.ack(99)
    assert {:ok, {0, "l1"}} = Outbox.peek()
  end

  test "a full outbox spills to the file and raises the alarm, and the spill drains in order", %{spill: path} do
    start_outbox(buffer_max: 2, spill_file: path)

    Outbox.push("l1")
    Outbox.push("l2")
    Outbox.push("l3")
    Outbox.push("l4")
    assert until!(fn -> Outbox.status().spilled == 2 end)

    status = Outbox.status()
    assert status.depth == 2
    assert status.alarm
    assert File.read!(path) =~ "2\tl3"
    assert File.read!(path) =~ "3\tl4"

    # the memory drains first, then the spill is loaded chunk by chunk
    assert {:ok, {0, "l1"}} = Outbox.peek()
    assert :ok = Outbox.ack(0)
    assert {:ok, {1, "l2"}} = Outbox.peek()
    assert :ok = Outbox.ack(1)
    assert {:ok, {2, "l3"}} = Outbox.peek()
    assert :ok = Outbox.ack(2)
    assert {:ok, {3, "l4"}} = Outbox.peek()
    assert :ok = Outbox.ack(3)
    assert :empty = Outbox.peek()
    assert Outbox.status().spilled == 0
  end

  test "a restart replays the spilled entries, seq preserved", %{spill: path} do
    start_outbox(buffer_max: 2, spill_file: path)

    Outbox.push("l1")
    Outbox.push("l2")
    Outbox.push("l3")
    assert until!(fn -> Outbox.status().spilled == 1 end)

    # the memory entries are lost with the crash (the design's memory outbox),
    # the spill is replayed
    stop_supervised!(Outbox)
    start_outbox(buffer_max: 2, spill_file: path)

    assert until!(fn -> Outbox.status().depth == 1 end)
    assert {:ok, {2, "l3"}} = Outbox.peek()
    assert Outbox.status().next_seq == 3
  end

  test "without a spill file a full outbox drops loudly and counts it" do
    start_outbox(buffer_max: 1)

    Outbox.push("l1")
    Outbox.push("l2")
    assert until!(fn -> Outbox.status().dropped == 1 end)

    status = Outbox.status()
    assert status.alarm
    assert status.depth == 1
    assert {:ok, {0, "l1"}} = Outbox.peek()
  end
end
