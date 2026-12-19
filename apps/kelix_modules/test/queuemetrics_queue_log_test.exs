defmodule Kelix.Mod.Queuemetrics.QueueLogTest do
  @moduledoc """
  The exact `queue_log` lines of lot Q1 (acd-queuemetric.md): every internal
  event transformed into the line QueueMetrics ingests, the identity rules
  (mapped queue, user part of the AOR — the full AOR for an external agent),
  and the eight-field shape.
  """
  use ExUnit.Case, async: true

  alias Kelix.Mod.Queuemetrics.QueueLog

  @mapping %{queue_map: %{}, agent_map: %{}, pause_codes: %{}}
  @key {"acd.example.com", "support"}

  test "ENTERQUEUE carries the callid, the queue and the caller" do
    assert [line] =
             QueueLog.call_lines(@key, {:enter, %{callid: "c-1", caller: "sip:alice@x.com", at: 1_700_000_000}}, @mapping)

    assert line == "1700000000|c-1|support@acd.example.com||ENTERQUEUE||sip:alice@x.com|"
    assert length(String.split(line, "|")) == 8
  end

  test "ENTERQUEUE without a caller keeps the field empty" do
    assert [line] = QueueLog.call_lines(@key, {:enter, %{callid: "c-1", caller: nil, at: 1_700_000_000}}, @mapping)
    assert line == "1700000000|c-1|support@acd.example.com||ENTERQUEUE|||"
  end

  test "the offer emits no line of its own — it materialises through its outcome" do
    assert QueueLog.call_lines(@key, {:offer, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_000}}, @mapping) == []
  end

  test "RINGNOANSWER carries the ring seconds" do
    assert [line] =
             QueueLog.call_lines(
               @key,
               {:ring_no_answer, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_010, ring_s: 15}},
               @mapping
             )

    assert line == "1700000010|c-1|support@acd.example.com|bob|RINGNOANSWER|15||"
  end

  test "a rejection carries its code next to the ring seconds" do
    assert [line] =
             QueueLog.call_lines(
               @key,
               {:ring_rejected, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_010, code: 486, ring_s: 3}},
               @mapping
             )

    assert line == "1700000010|c-1|support@acd.example.com|bob|RINGNOANSWER|3|486|"
  end

  test "CONNECT carries the wait time and the ring time, agent is the user part" do
    assert [line] =
             QueueLog.call_lines(
               @key,
               {:connected, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_020, wait_s: 20, ring_s: 5}},
               @mapping
             )

    assert line == "1700000020|c-1|support@acd.example.com|bob|CONNECT|20||5"
  end

  test "COMPLETEAGENT and COMPLETECALLER carry the wait and the talk time" do
    event = {:completed, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_120, wait_s: 20, talk_s: 100, by: :agent}}
    assert [line] = QueueLog.call_lines(@key, event, @mapping)
    assert line == "1700000120|c-1|support@acd.example.com|bob|COMPLETEAGENT|20|100|"

    event = {:completed, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_120, wait_s: 20, talk_s: 100, by: :caller}}
    assert [line] = QueueLog.call_lines(@key, event, @mapping)
    assert line == "1700000120|c-1|support@acd.example.com|bob|COMPLETECALLER|20|100|"
  end

  test "ABANDON carries the position and the wait time, agent empty when none was offered" do
    assert [line] =
             QueueLog.call_lines(
               @key,
               {:abandoned, %{callid: "c-1", agent: nil, at: 1_700_000_030, wait_s: 30, position: 2}},
               @mapping
             )

    assert line == "1700000030|c-1|support@acd.example.com||ABANDON|2|30|"

    assert [line] =
             QueueLog.call_lines(
               @key,
               {:abandoned, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_030, wait_s: 30, position: nil}},
               @mapping
             )

    assert line == "1700000030|c-1|support@acd.example.com|bob|ABANDON||30|"
  end

  test "an external agent is exported with its FULL AOR, a local one with its user part" do
    event = {:connected, %{callid: "c-1", agent: "alice@partner.net", at: 1_700_000_020, wait_s: 1, ring_s: 1}}

    assert [local] = QueueLog.call_lines(@key, event, @mapping, false)
    assert local =~ "|alice|CONNECT|"

    assert [external] = QueueLog.call_lines(@key, event, @mapping, true)
    assert external =~ "|alice@partner.net|CONNECT|"  end

  test "the mapping tables override the queue, agent and pause code identities" do
    mapping = %{
      queue_map: %{"support@acd.example.com" => "support-qm"},
      agent_map: %{"bob@x.com" => "Agent/101"},
      pause_codes: %{"autopause" => "11"}
    }

    assert [line] =
             QueueLog.call_lines(
               @key,
               {:connected, %{callid: "c-1", agent: "bob@x.com", at: 1_700_000_020, wait_s: 1, ring_s: 1}},
               mapping
             )

    assert line == "1700000020|c-1|support-qm|Agent/101|CONNECT|1||1"

    assert [line] =
             QueueLog.agent_lines({:autopause, %{key: @key, aor: "bob@x.com", at: 1_700_000_020}}, mapping)

    assert line == "1700000020||support-qm|Agent/101|PAUSE|11||"
  end

  test "autopause and unautopause are PAUSE / UNPAUSE with the code" do
    assert [pause] =
             QueueLog.agent_lines({:autopause, %{key: @key, aor: "bob@x.com", at: 1_700_000_020}}, @mapping)

    assert pause == "1700000020||support@acd.example.com|bob|PAUSE|autopause||"

    assert [unpause] =
             QueueLog.agent_lines({:unautopause, %{key: @key, aor: "bob@x.com", at: 1_700_000_040}}, @mapping)

    assert unpause == "1700000040||support@acd.example.com|bob|UNPAUSE|autopause||"
  end

  test "a state_changed carries no line of its own — the module edge-detects" do
    assert QueueLog.agent_lines({:state_changed, %{aor: "bob@x.com", at: 1_700_000_020}}, @mapping) == []
  end

  test "transition lines are emitted once per member queue" do
    queues = [{"acd.example.com", "support"}, {"acd.example.com", "sales"}]

    assert [l1, l2] =
             QueueLog.transition_lines(:login, "bob@x.com", queues, 1_700_000_020, @mapping, false)

    assert l1 == "1700000020||support@acd.example.com|bob|AGENTLOGIN|||"
    assert l2 == "1700000020||sales@acd.example.com|bob|AGENTLOGIN|||"

    assert [l1] = QueueLog.transition_lines(:logout, "bob@x.com", [hd(queues)], 1_700_000_020, @mapping, false)
    assert l1 == "1700000020||support@acd.example.com|bob|AGENTLOGOFF|||"

    assert [l1] =
             QueueLog.transition_lines({:pause, "away"}, "bob@x.com", [hd(queues)], 1_700_000_020, @mapping, false)

    assert l1 == "1700000020||support@acd.example.com|bob|PAUSE|away||"

    assert [l1] = QueueLog.transition_lines(:unpause, "bob@x.com", [hd(queues)], 1_700_000_020, @mapping, false)
    assert l1 == "1700000020||support@acd.example.com|bob|UNPAUSE|||"

    assert [l1] =
             QueueLog.transition_lines(:wrapup_start, "bob@x.com", [hd(queues)], 1_700_000_020, @mapping, false)

    assert l1 == "1700000020||support@acd.example.com|bob|WRAPUPSTART|||"

    assert [l1] =
             QueueLog.transition_lines(:wrapup_stop, "bob@x.com", [hd(queues)], 1_700_000_020, @mapping, false)

    assert l1 == "1700000020||support@acd.example.com|bob|WRAPUPSTOP|||"
  end
end
