defmodule Kelix.Mod.Queue.Policy do
  @moduledoc """
  The distribution policy (design `docs/design/DESIGN-ACD.md` decision 4; lot
  A4 of `docs/design/acd-plan.md`): **one function takes the waiting calls and
  the available agents and answers which call gets which agent**. The queue
  server holds no ordering of its own beyond arrival order — a score-based
  policy will choose otherwise, and must change nothing outside this module.

  Both policies shipped here serve the calls in arrival order; that is a
  property of the two policies, not of the queue.

      iex> calls = [%{id: :c1, tried: MapSet.new()}, %{id: :c2, tried: MapSet.new()}]
      iex> agents = [%{aor: "a@x", last_call_ended_at: nil}, %{aor: "b@x", last_call_ended_at: 10}]
      iex> {pairs, _} = Kelix.Mod.Queue.Policy.choose("round_robin", calls, agents, %{last_offered: nil, members: ["a@x", "b@x"]})
      iex> pairs
      [c1: "a@x", c2: "b@x"]

  A call already offered an agent keeps it in `tried` and is not offered it
  again for the same call; the server clears `tried` when a round is complete
  and parks the call for `retry` seconds.
  """

  @type call :: %{id: term(), tried: MapSet.t()}
  @type agent :: %{aor: String.t(), last_call_ended_at: integer() | nil}
  @type ctx :: %{last_offered: String.t() | nil, members: [String.t()]}
  @type pair :: {term(), String.t()}

  @doc """
  `choose(strategy, calls, agents, ctx)` answers the pairs to serve now:
  `{pairs, ctx}` with `ctx.last_offered` advanced for `round_robin`.

  - `calls` — the waiting calls in arrival order, each `%{id:, tried:}`;
  - `agents` — the available agents (logged in, present, not paused, not on a
    call, not reserved, out of wrap-up), each `%{aor:, last_call_ended_at:}`;
  - `ctx.members` — the queue's member order, the rotation axis of
    `round_robin`.
  """
  @spec choose(String.t(), [call()], [agent()], ctx()) :: {[pair()], ctx()}
  def choose(strategy, calls, agents, ctx) do
    eligible = Map.new(agents, &{&1.aor, &1})

    {pairs, ctx, _taken} =
      Enum.reduce(calls, {[], ctx, MapSet.new()}, fn call, {pairs, ctx, taken} ->
        free =
          agents
          |> Enum.filter(fn a ->
            not MapSet.member?(taken, a.aor) and not MapSet.member?(call.tried, a.aor)
          end)
          |> Map.new(&{&1.aor, &1})

        case pick(strategy, free, ctx, eligible) do
          nil -> {pairs, ctx, taken}
          {aor, ctx} -> {[{call.id, aor} | pairs], ctx, MapSet.put(taken, aor)}
        end
      end)

    {Enum.reverse(pairs), ctx}
  end

  # round_robin: the member after the last one offered a call, in member order.
  defp pick("round_robin", free, ctx, _all) do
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

  # longest_idle: the member whose last queue call ended earliest; a member who
  # never took one comes first.
  defp pick("longest_idle", free, ctx, _all) do
    case free
         |> Map.values()
         |> Enum.sort_by(&{&1.last_call_ended_at != nil, &1.last_call_ended_at || 0}) do
      [] -> nil
      [agent | _] -> {agent.aor, ctx}
    end
  end

  defp pick(_unknown, _free, _ctx, _all), do: nil
end
