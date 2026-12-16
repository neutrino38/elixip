defmodule Kelix.Mod.Queue.Policy.RoundRobin do
  @moduledoc """
  `round_robin`: the member after the last one offered a call, in member order
  — the rotation `ctx.last_offered` keeps across the calls and the polls.
  """

  @behaviour Kelix.Mod.Queue.Policy
  alias Kelix.Mod.Queue.Policy

  @impl Policy
  def name(), do: "round_robin"

  @impl Policy
  def pick(free, ctx) do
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
