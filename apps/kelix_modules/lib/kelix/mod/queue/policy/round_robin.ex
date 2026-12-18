defmodule Kelix.Mod.Queue.Policy.RoundRobin do
  @moduledoc """
  `round_robin`: the member after the last one offered a call, in member order
  — the rotation `ctx.last_offered` keeps across the calls and the polls, over
  the member order `ctx.members` the server seeds through `init/2` at every
  definition update.
  """

  @behaviour Kelix.Mod.Queue.Policy
  alias Kelix.Mod.Queue.Policy

  @impl Policy
  def name(), do: "round_robin"

  # The ctx from the seeds: the queue's member order (the rotation axis) laid
  # over the rotation point the previous ctx kept — the rotation survives a
  # definition update, whatever else changed.
  @impl Policy
  def init(_params, %{members: members} = seeds) do
    case seeds[:ctx] do
      %{last_offered: aor} when is_binary(aor) -> %{members: members, last_offered: aor}
      _other -> %{members: members, last_offered: nil}
    end
  end

  # The global decision, on the greedy fold the arrival-order policies share.
  @impl Policy
  def choose(calls, agents, ctx), do: Policy.greedy(calls, agents, ctx, &pick/2)

  # The calls are served in the order they are given (arrival order): the
  # waiting list may display that order as positions.
  @impl Policy
  def positions(calls, _ctx), do: Enum.map(calls, & &1.id)

  # The member after the last one offered a call, in member order.
  defp pick(free, ctx) do
    order = ctx.members
    n = length(order)

    start =
      case Enum.find_index(order, &(&1 == ctx.last_offered)) do
        nil -> 0
        i -> rem(i + 1, n)
      end

    if n == 0 do
      nil
    else
      candidate =
        Enum.find(0..(n - 1), fn i -> Map.has_key?(free, Enum.at(order, rem(start + i, n))) end)

      case candidate do
        nil ->
          nil

        i ->
          aor = Enum.at(order, rem(start + i, n))
          {aor, %{ctx | last_offered: aor}}
      end
    end
  end
end
