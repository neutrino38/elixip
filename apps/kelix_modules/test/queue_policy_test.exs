defmodule Kelix.Mod.Queue.PolicyTest do
  @moduledoc """
  The policy factory (design decision 4): the registry of the policy modules,
  `find/1` answering a module's pick function by the name it declares, and the
  pairing `choose/4` folds the waiting calls onto — for the two shipped
  policies, whose behaviour is also proven end to end by
  `queue_distribution_test.exs`.
  """

  use ExUnit.Case, async: true

  alias Kelix.Mod.Queue.Policy

  @agents [
    %{aor: "a@x", last_call_ended_at: nil},
    %{aor: "b@x", last_call_ended_at: 10},
    %{aor: "c@x", last_call_ended_at: 2}
  ]

  defp call(id, tried \\ []),
    do: %{id: id, tried: MapSet.new(tried)}

  # ── the factory ─────────────────────────────────────────────────────────────

  test "the names the registered modules declare, and the function each answers" do
    assert Policy.names() == ["longest_idle", "round_robin"]
    assert is_function(Policy.find("round_robin"), 2)
    assert is_function(Policy.find("longest_idle"), 2)
    assert Policy.find("nope") == nil
  end

  test "an unregistered strategy pairs nobody, whatever the calls and agents" do
    ctx = %{last_offered: nil, members: ["a@x", "b@x"]}
    assert {[], ^ctx} = Policy.choose("nope", [call(:c1)], @agents, ctx)
  end

  # ── the pairing ─────────────────────────────────────────────────────────────

  test "round_robin: the member after the last offered, in member order" do
    ctx = %{last_offered: nil, members: ["a@x", "b@x", "c@x"]}

    assert {[c1: "a@x", c2: "b@x"], %{last_offered: "b@x"}} =
             Policy.choose("round_robin", [call(:c1), call(:c2)], @agents, ctx)

    # the rotation point turns: the next ask starts after c@x
    assert {[c1: "c@x"], _} =
             Policy.choose("round_robin", [call(:c1)], @agents, %{last_offered: "b@x", members: ["a@x", "b@x", "c@x"]})
  end

  test "longest_idle: the never-served first, then the earliest last call" do
    ctx = %{last_offered: nil, members: ["a@x", "b@x", "c@x"]}

    # a@x never took a call: it comes before c@x (whose last call ended first)
    assert {[c1: "a@x"], _} = Policy.choose("longest_idle", [call(:c1)], @agents, ctx)

    once = [%{aor: "b@x", last_call_ended_at: 10}, %{aor: "c@x", last_call_ended_at: 2}]
    assert {[c1: "c@x", c2: "b@x"], _} = Policy.choose("longest_idle", [call(:c1), call(:c2)], once, ctx)
  end

  test "a call's tried round and the agents already taken bound the pairing" do
    ctx = %{last_offered: nil, members: ["a@x", "b@x", "c@x"]}

    # a@x was tried for c1 already: the rotation skips it
    assert {[c1: "b@x"], _} = Policy.choose("round_robin", [call(:c1, ["a@x"])], @agents, ctx)

    # an agent given to one call is not given to the next
    assert {[c1: "a@x", c2: "b@x"], _} =
             Policy.choose("round_robin", [call(:c1), call(:c2)], @agents, ctx)
  end

  test "no free agent answers no pair, and the ctx comes back unchanged" do
    ctx = %{last_offered: nil, members: []}
    assert {[], ^ctx} = Policy.choose("round_robin", [call(:c1)], [], ctx)
    assert {[], ^ctx} = Policy.choose("longest_idle", [call(:c1)], [], ctx)
  end
end
