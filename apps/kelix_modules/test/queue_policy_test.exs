defmodule Kelix.Mod.Queue.PolicyTest do
  @moduledoc """
  The policy contract v2 (design `docs/design/acd-politiques-prio-variables.md`
  §1): the registry of the policy modules, `find/1` answering a module by the
  name it declares, the global `choose/4` with the ctx round-tripped whole,
  the `init/3` seeding, the `positions/3` capacity — pinched as a faithful
  projection of the choice — and `implements?/2`. The two shipped policies'
  behaviour is also proven end to end by `queue_distribution_test.exs`.
  """

  use ExUnit.Case, async: true

  alias Kelix.Mod.Queue.Policy

  @members ["a@x", "b@x", "c@x"]

  @agents [
    %{aor: "a@x", last_call_ended_at: nil},
    %{aor: "b@x", last_call_ended_at: 10},
    %{aor: "c@x", last_call_ended_at: 2}
  ]

  defp call(id, tried \\ []), do: %{id: id, tried: MapSet.new(tried)}

  defp rr_ctx(last_offered \\ nil), do: Policy.init("round_robin", %{}, %{members: @members, ctx: %{last_offered: last_offered}})

  # ── the factory ─────────────────────────────────────────────────────────────

  test "the names the registered modules declare, and the module each answers" do
    assert Policy.names() == ["longest_idle", "round_robin"]
    assert Policy.find("round_robin") == Kelix.Mod.Queue.Policy.RoundRobin
    assert Policy.find("longest_idle") == Kelix.Mod.Queue.Policy.LongestIdle
    assert Policy.find("nope") == nil
  end

  test "an unregistered strategy pairs nobody, whatever the calls and agents" do
    ctx = rr_ctx()
    assert {[], ^ctx} = Policy.choose("nope", [call(:c1)], @agents, ctx)
  end

  # ── the ctx: init and round-trip ────────────────────────────────────────────

  test "init seeds the ctx from the members, keeping the state it had" do
    assert %{members: @members, last_offered: nil} = Policy.init("round_robin", %{}, %{members: @members})

    # the previous ctx is a seed: the rotation point survives the re-seed
    assert %{members: @members, last_offered: "b@x"} =
             Policy.init("round_robin", %{}, %{members: @members, ctx: rr_ctx("b@x")})

    # a module without init/2 keeps the ctx it is given, an empty map when none
    assert Policy.init("longest_idle", %{}, %{}) == %{}
    assert Policy.init("longest_idle", %{}, %{ctx: %{anything: 1}}) == %{anything: 1}
    assert Policy.init("nope", %{}, %{}) == %{}
  end

  test "the ctx choose answers is the one to give back — round-tripped whole" do
    # the rotation point turns with the pairs the policy answers, and the next
    # ask starts from there: the server stores the ctx without reading it
    {pairs, ctx} = Policy.choose("round_robin", [call(:c1), call(:c2)], @agents, rr_ctx())
    assert pairs == [c1: "a@x", c2: "b@x"]
    assert ctx == %{members: @members, last_offered: "b@x"}

    assert {[c1: "c@x"], _} = Policy.choose("round_robin", [call(:c1)], @agents, ctx)
  end

  # ── the pairing ─────────────────────────────────────────────────────────────

  test "round_robin: the member after the last offered, in member order" do
    assert {[c1: "a@x", c2: "b@x"], _} =
             Policy.choose("round_robin", [call(:c1), call(:c2)], @agents, rr_ctx())

    assert {[c1: "c@x"], _} = Policy.choose("round_robin", [call(:c1)], @agents, rr_ctx("b@x"))
  end

  test "longest_idle: the never-served first, then the earliest last call" do
    # a@x never took a call: it comes before c@x (whose last call ended first)
    assert {[c1: "a@x"], _} = Policy.choose("longest_idle", [call(:c1)], @agents, %{})

    once = [%{aor: "b@x", last_call_ended_at: 10}, %{aor: "c@x", last_call_ended_at: 2}]
    assert {[c1: "c@x", c2: "b@x"], _} = Policy.choose("longest_idle", [call(:c1), call(:c2)], once, %{})
  end

  test "a call's tried round and the agents already taken bound the pairing" do
    # a@x was tried for c1 already: the rotation skips it
    assert {[c1: "b@x"], _} = Policy.choose("round_robin", [call(:c1, ["a@x"])], @agents, rr_ctx())

    # an agent given to one call is not given to the next
    assert {[c1: "a@x", c2: "b@x"], _} =
             Policy.choose("round_robin", [call(:c1), call(:c2)], @agents, rr_ctx())
  end

  test "no free agent answers no pair, and the ctx comes back unchanged" do
    ctx = rr_ctx()
    assert {[], ^ctx} = Policy.choose("round_robin", [call(:c1)], [], ctx)
    assert {[], ^ctx} = Policy.choose("longest_idle", [call(:c1)], [], ctx)
  end

  # ── the positions capacity ──────────────────────────────────────────────────

  test "implements?: one capability = one optional callback, nothing else" do
    for strategy <- Policy.names() do
      assert Policy.implements?(strategy, :positions) == true
      assert Policy.implements?(strategy, :estimate) == false
      assert Policy.implements?(strategy, :observe) == false
    end

    assert Policy.implements?("round_robin", :init) == true
    assert Policy.implements?("longest_idle", :init) == false

    # an unregistered strategy implements nothing
    assert Policy.implements?("nope", :positions) == false
  end

  test "positions: the calls in the order the policy would serve them" do
    calls = [call(:c1), call(:c2), call(:c3)]
    assert Policy.positions("round_robin", calls, rr_ctx()) == [:c1, :c2, :c3]
    assert Policy.positions("longest_idle", calls, %{}) == [:c1, :c2, :c3]
  end

  # The projection must be faithful (the plan §1): whatever the agents free,
  # choose serves the calls in the order positions announces — the display
  # may show it, so the order may not lie.
  test "positions is a faithful projection of what choose would serve" do
    calls = [call(:c1), call(:c2), call(:c3)]

    for strategy <- Policy.names(),
            n_agents <- 0..3,
            n_tried <- 0..2 do
      agents = Enum.take(@agents, n_agents)

      # a tried round bounds the pairing as much as the agents taken: the
      # first call may have tried the first agents already
      tried = calls |> Enum.with_index() |> Enum.map(fn {c, i} -> call(c.id, Enum.take(@agents, max(0, n_tried - i))) end)

      {pairs, _} = Policy.choose(strategy, tried, agents, rr_ctx())
      assert Enum.map(pairs, &elem(&1, 0)) == Enum.take(Policy.positions(strategy, tried, rr_ctx()), length(pairs))
    end
  end
end
