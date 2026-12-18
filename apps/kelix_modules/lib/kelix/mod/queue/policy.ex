defmodule Kelix.Mod.Queue.Policy do
  @moduledoc """
  The distribution policies (design `docs/design/DESIGN-ACD.md` decision 4; the
  contract v2 of `docs/design/acd-politiques-prio-variables.md` §1): **one
  function sees all the waiting calls and all the available agents, and answers
  the complete pairing**. The queue server holds no ordering of its own beyond
  arrival order — a score-based policy will choose otherwise, and must change
  nothing outside these modules.

  A policy is **one module** implementing the behaviour below, registered in
  the registry: `find/1` is the factory that answers the module by the name it
  declares, and `choose/4` delegates to its `choose/3`. `RoundRobin` and
  `LongestIdle` ship here; another strategy is a new module and one line in
  the registry.

  The `ctx` is **opaque and round-tripped whole**: the server keeps what
  `init/3` answers, passes it to `choose/4` and stores the ctx the policy
  returns, without reading its fields — that is how a stateful policy (the SLA
  score's windows) carries its own state across the decisions.

  **One capability = one optional callback.** `params/0`, `init/2`, `observe/2`,
  `estimate/3` and `positions/2` exist only on the modules that implement them;
  `implements?/2` answers the question, and no parallel flag is kept — the
  absence of the callback IS the answer. `positions/2` (the order the policy
  would serve the waiting calls in) is a promise the caller may display, so
  its order must be a faithful projection of what `choose/3` would answer —
  a property `queue_policy_test.exs` pinches.

  Both policies shipped here serve the calls in arrival order; that is a
  property of the two policies, not of the queue.

      iex> calls = [%{id: :c1, tried: MapSet.new()}, %{id: :c2, tried: MapSet.new()}]
      iex> agents = [%{aor: "a@x", last_call_ended_at: nil}, %{aor: "b@x", last_call_ended_at: 10}]
      iex> ctx = Kelix.Mod.Queue.Policy.init("round_robin", %{}, %{members: ["a@x", "b@x"]})
      iex> {pairs, _ctx} = Kelix.Mod.Queue.Policy.choose("round_robin", calls, agents, ctx)
      iex> pairs
      [c1: "a@x", c2: "b@x"]

  A call already offered an agent keeps it in `tried` and is not offered it
  again for the same call; the server clears `tried` when a round is complete
  and parks the call for `retry` seconds.
  """

  @doc """
  The behaviour a distribution policy implements: the name its module declares,
  and the global choice of the pairs — every optional capability below is a
  callback the module implements only when it has the capacity.
  """

  @type call :: %{id: term(), tried: MapSet.t()}
  @type agent :: %{aor: String.t(), last_call_ended_at: integer() | nil}
  @type pair :: {term(), String.t()}
  # The policy's own state, opaque to the server: init/3 answers it, choose/4
  # round-trips it, and no code outside the policy module reads its fields.
  @type ctx :: term()
  @type free :: %{String.t() => agent()}

  @type event ::
          {:answered, client :: String.t() | nil, waited :: non_neg_integer(),
           duration :: non_neg_integer()}
          | {:abandoned, client :: String.t() | nil, waited :: non_neg_integer()}

  @callback name() :: String.t()
  # the policy's parameter schema, `{name, type, default, min}` — lot 3 of the
  # plan wires it to `strategy_params`
  @callback params() :: [{String.t(), atom(), term(), number() | nil}]
  # the ctx under `params` (per-queue, lot 3) and `seeds` — what the server
  # knows: `members` (the queue's member AORs, the rotation axis) and `ctx`
  # (the ctx as it stands: the state survives an update)
  @callback init(params :: map(), seeds :: map()) :: ctx()
  # the decision: every waiting call, every available agent, the complete
  # pairing — pure, the ctx it answers is the one the server keeps
  @callback choose([call()], [agent()], ctx()) :: {[pair()], ctx()}
  # an outcome between two decisions (lot 5 feeds the SLA windows)
  @callback observe(event(), ctx()) :: ctx()
  # the estimated wait of each call, in seconds — an answer to Little's law or
  # the blank simulation of the plan §5 (lot 6 wires it to the announcement)
  @callback estimate([call()], [agent()], ctx()) :: %{optional(term()) => number()}
  # the waiting calls in the order the policy would serve them — a projection
  # of choose/3 the caller may display, so only a policy that maintains a
  # position (arrival order) implements it
  @callback positions([call()], ctx()) :: [term()]

  @optional_callbacks [params: 0, init: 2, observe: 2, estimate: 3, positions: 2]

  # The registry: the shipped policies, one module each — the name each module
  # declares is the key. Another strategy is a module implementing the
  # behaviour and one line here.
  @policies %{
    "round_robin" => Kelix.Mod.Queue.Policy.RoundRobin,
    "longest_idle" => Kelix.Mod.Queue.Policy.LongestIdle
  }

  # The arity of each optional capability — what implements?/2 looks for.
  @capabilities %{params: 0, init: 2, observe: 2, estimate: 3, positions: 2}

  @doc "The distribution policies — the names the registered modules declare."
  @spec names() :: [String.t()]
  def names(), do: @policies |> Map.keys() |> Enum.sort()

  @doc """
  The factory: the policy of `name`, as its module — or nil when no registered
  module declares the name.
  """
  @spec find(String.t()) :: module() | nil
  def find(name) when is_binary(name), do: Map.get(@policies, name)

  @doc """
  Whether the policy of `strategy` implements the optional `capability`
  (`:params`, `:init`, `:observe`, `:estimate` or `:positions`) — the answer
  the display surfaces branch on; an unregistered strategy implements nothing.
  The module is loaded first: `function_exported?/3` would answer false for a
  policy nobody called yet, and the first `init/3` of a server is exactly that
  moment.
  """
  @spec implements?(String.t(), :params | :init | :observe | :estimate | :positions) ::
          boolean()
  def implements?(strategy, capability) do
    case find(strategy) do
      nil ->
        false

      module ->
        _ = Code.ensure_loaded(module)

        case Map.fetch(@capabilities, capability) do
          :error -> raise ArgumentError, "no such capability: #{inspect(capability)}"
          {:ok, arity} -> function_exported?(module, capability, arity)
        end
    end
  end

  @doc """
  The ctx of `strategy` under `params` (per-queue, lot 3) and `seeds` — what
  the server keeps opaque and round-trips to `choose/4`. The seeds carry what
  the server knows: `members` (the queue's member AORs) and `ctx` (the ctx as
  it stands, so a stateful policy survives an update). A module without
  `init/2` keeps the ctx it is given, an empty map when there is none.
  """
  @spec init(String.t(), map(), map()) :: ctx()
  def init(strategy, params, seeds) when is_map(seeds) do
    case find(strategy) do
      nil ->
        Map.get(seeds, :ctx, %{})

      module ->
        if implements?(strategy, :init),
          do: module.init(params, seeds),
          else: Map.get(seeds, :ctx, %{})
    end
  end

  @doc """
  `choose(strategy, calls, agents, ctx)` asks the policy's `choose/3` —
  `{pairs, ctx}` is the complete pairing and the ctx the server keeps whole.

  - `calls` — the waiting calls in arrival order, each `%{id:, tried:}`;
  - `agents` — the available agents (logged in, present, not paused, not on a
    call, not reserved, out of wrap-up), each `%{aor:, last_call_ended_at:}`;
  - an unregistered strategy pairs nobody, whatever the calls and agents.
  """
  @spec choose(String.t(), [call()], [agent()], ctx()) :: {[pair()], ctx()}
  def choose(strategy, calls, agents, ctx) do
    case find(strategy) do
      nil -> {[], ctx}
      module -> module.choose(calls, agents, ctx)
    end
  end

  @doc """
  The order the policy of `strategy` would serve `calls` in — a faithful
  projection of `choose/4`, or nil when the policy maintains no position (the
  display surfaces branch on that nil, they never invent one).
  """
  @spec positions(String.t(), [call()], ctx()) :: [term()] | nil
  def positions(strategy, calls, ctx) do
    if implements?(strategy, :positions), do: find(strategy).positions(calls, ctx)
  end

  @doc """
  The greedy fold the arrival-order policies share (the fold of the contract
  v1, now a helper): the calls in the order they are given, `pick` answering
  one agent for one call among the free ones — an agent taken by one call is
  not offered the next, and neither is one in that call's `tried` round.
  """
  @spec greedy([call()], [agent()], ctx(), (free(), ctx() -> {String.t(), ctx()} | nil)) ::
          {[pair()], ctx()}
  def greedy(calls, agents, ctx, pick) do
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
