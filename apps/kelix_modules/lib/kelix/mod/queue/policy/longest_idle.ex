defmodule Kelix.Mod.Queue.Policy.LongestIdle do
  @moduledoc """
  `longest_idle`: the member whose last queue call ended earliest; a member
  who never took one comes first.
  """

  @behaviour Kelix.Mod.Queue.Policy
  alias Kelix.Mod.Queue.Policy

  @impl Policy
  def name(), do: "longest_idle"

  @impl Policy
  def pick(free, ctx) do
    case free
         |> Map.values()
         |> Enum.sort_by(&{&1.last_call_ended_at != nil, &1.last_call_ended_at || 0}) do
      [] -> nil
      [agent | _] -> {agent.aor, ctx}
    end
  end
end
