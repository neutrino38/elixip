defmodule Kelix.Mod.Queue.Policy.LongestIdle do
  @moduledoc """
  `longest_idle`: the member whose last queue call ended earliest; a member
  who never took one comes first. Carries no ctx of its own — the one it is
  given round-trips unchanged.
  """

  @behaviour Kelix.Mod.Queue.Policy
  alias Kelix.Mod.Queue.Policy

  @impl Policy
  def name(), do: "longest_idle"

  # The global decision, on the greedy fold the arrival-order policies share.
  @impl Policy
  def choose(calls, agents, ctx), do: Policy.greedy(calls, agents, ctx, &pick/2)

  # The calls are served in the order they are given (arrival order): the
  # waiting list may display that order as positions.
  @impl Policy
  def positions(calls, _ctx), do: Enum.map(calls, & &1.id)

  # The member whose last queue call ended earliest; never took one comes first.
  defp pick(free, ctx) do
    case free
         |> Map.values()
         |> Enum.sort_by(&{&1.last_call_ended_at != nil, &1.last_call_ended_at || 0}) do
      [] -> nil
      [agent | _] -> {agent.aor, ctx}
    end
  end
end
