defmodule Kelix.Mod.Queue.Policy do
  @moduledoc """
  The distribution policies (design `docs/design/DESIGN-ACD.md` decision 4; lot
  A4 of `docs/design/acd-plan.md`): **one function takes the waiting calls and
  the available agents and answers which call gets which agent**. The queue
  server holds no ordering of its own beyond arrival order — a score-based
  policy will choose otherwise, and must change nothing outside these modules.

  A policy is **one module** implementing the behaviour below, registered in
  the registry: `find/1` is the factory that answers the module's pick
  function by the name it declares, and `choose/4` folds the waiting calls
  onto it. `RoundRobin` and `LongestIdle` ship here; another strategy is a
  new module and one line in the registry.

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

  @doc """
  The behaviour a distribution policy implements: the name its module
  declares, and the choice of one agent for one call among the free ones.
  """

  @type call :: %{id: term(), tried: MapSet.t()}
  @type agent :: %{aor: String.t(), last_call_ended_at: integer() | nil}
  @type ctx :: %{last_offered: String.t() | nil, members: [String.t()]}
  @type pair :: {term(), String.t()}
  @type free :: %{String.t() => agent()}

  @callback name() :: String.t()
  @callback pick(free(), ctx()) :: {String.t(), ctx()} | nil

  # The registry: the shipped policies, one module each — the name each module
  # declares is the key. Another strategy is a module implementing the
  # behaviour and one line here.
  @policies %{
    "round_robin" => Kelix.Mod.Queue.Policy.RoundRobin,
    "longest_idle" => Kelix.Mod.Queue.Policy.LongestIdle
  }

  @doc "The distribution policies — the names the registered modules declare."
  @spec names() :: [String.t()]
  def names(), do: @policies |> Map.keys() |> Enum.sort()

  @doc """
  The factory: the policy of `name`, as its pick function — or nil when no
  registered module declares the name.
  """
  @spec find(String.t()) :: (free(), ctx() -> {String.t(), ctx()} | nil) | nil
  def find(name) when is_binary(name) do
    case Map.fetch(@policies, name) do
      {:ok, module} -> &module.pick/2
      :error -> nil
    end
  end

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
    case find(strategy) do
      nil ->
        {[], ctx}

      pick ->
        {pairs, ctx, _taken} =
          Enum.reduce(calls, {[], ctx, MapSet.new()}, fn call, {pairs, ctx, taken} ->
            free =
              agents
              |> Enum.filter(fn a ->
                not MapSet.member?(taken, a.aor) and not MapSet.member?(call.tried, a.aor)
              end)
              |> Map.new(&{&1.aor, &1})

            case pick.(free, ctx) do
              nil -> {pairs, ctx, taken}
              {aor, ctx} -> {[{call.id, aor} | pairs], ctx, MapSet.put(taken, aor)}
            end
          end)

        {Enum.reverse(pairs), ctx}
    end
  end
end
