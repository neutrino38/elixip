defmodule Kelix.Mod.Queue.Server do
  @moduledoc """
  One queue's process, registered under `{domain, slug}` in
  `Kelix.Mod.Queue.Servers` (design `docs/design/DESIGN-ACD.md`, decision 3):
  the members, the waiting calls and the counters live here, so one queue's
  hunt never waits behind another queue's.

  This lot (A2 of `acd-plan.md`) only has the server hold the definition the
  service pushes it; the distribution — `next_target/3` as a
  `SIP.B2bua.TargetProvider` — lands in lot A4.
  """

  use GenServer

  alias Kelix.Mod.Queue.Definition

  @registry Kelix.Mod.Queue.Servers

  def start_link(opts) when is_list(opts) do
    key = Keyword.fetch!(opts, :key)
    GenServer.start_link(__MODULE__, opts, name: {:via, Registry, {@registry, key}})
  end

  def child_spec(opts) when is_list(opts) do
    key = Keyword.fetch!(opts, :key)

    %{
      id: {:queue_server, key},
      start: {__MODULE__, :start_link, [opts]},
      # the service recreates the server on every change; one that crashes is
      # rebuilt by the next sync, not by the supervisor
      restart: :temporary
    }
  end

  @doc "The pid of the server of `key = {domain, slug}`, or nil."
  @spec whereis({String.t(), String.t()}) :: pid() | nil
  def whereis(key), do: GenServer.whereis({:via, Registry, {@registry, key}})

  @doc "The definition the server of `key` currently holds."
  @spec definition({String.t(), String.t()}) :: Definition.t() | {:error, :not_found}
  def definition(key) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, :definition)
    end
  end

  @doc false
  def update(key, %Definition{} = definition) do
    case whereis(key) do
      nil -> {:error, :not_found}
      pid -> GenServer.call(pid, {:update, definition})
    end
  end

  @impl GenServer
  def init(opts) do
    {:ok, %{definition: Keyword.fetch!(opts, :definition)}}
  end

  @impl GenServer
  def handle_call(:definition, _from, state), do: {:reply, state.definition, state}

  def handle_call({:update, %Definition{} = definition}, _from, state) do
    {:reply, :ok, %{state | definition: definition}}
  end
end
