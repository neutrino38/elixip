defmodule Kelix.Mod.Queuemetrics.ConfigSync do
  @moduledoc """
  The configuration mirror of lot Q4 (`docs/design/acd-queuemetric.md`): push
  the queues and the agents kelixip knows to QueueMetrics, so the reports and
  the realtime name the same things the event lines name — **the same identity
  functions** (`Kelix.Mod.Queuemetrics.QueueLog`) build both, which is what
  keeps the mirror and the event stream from ever disagreeing.

  Sober v1, and written down because it is a choice:

    * **create / update only** — an entity that disappears from kelixip is
      logged and dropped from the tracking, never deleted on QueueMetrics
      (the design lets the JSON synchroniser delete "selon des permissions
      configurables"; v1 keeps the delete out);
    * **never a wild creation** — the sync pushes only what kelixip knows, and
      with `sync_mapped_only = true` only what the mapping tables declare
      explicitly: an unmapped queue or member then raises the alarm (once per
      entity) and is skipped, instead of being created under a guessed name;
    * **retried, not lost** — an entity whose push fails keeps its old
      fingerprint and is pushed again at the next interval.

  The sync runs at start and then every `sync_interval_ms` (default 60 s): it
  re-lists the queues, diffs against the last pushed fingerprints and pushes
  only what is new or changed. The transport is
  `Kelix.Mod.Queuemetrics.Sink.ConfigApi` (`jsonEditorApi.do`, contract pending
  Q0).
  """

  use GenServer
  require Logger

  alias Kelix.Mod.Queue
  alias Kelix.Mod.Queue.Member
  alias Kelix.Mod.Queuemetrics.{QueueLog, Sink.ConfigApi}

  @name __MODULE__
  @default_interval_ms 60_000

  # ── API ──────────────────────────────────────────────────────────────────────

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: @name)
  end

  @doc "Force a sync now (the tests use it; the timer does it otherwise)."
  @spec sync_now() :: :ok
  def sync_now, do: send(@name, :sync)

  @doc "The sync state for `kelictl queuemetrics status`."
  @spec status() :: map()
  def status, do: GenServer.call(@name, :status)

  # ── GenServer ───────────────────────────────────────────────────────────────

  @impl GenServer
  def init(opts) do
    config = Keyword.fetch!(opts, :config)
    raw = Keyword.get(opts, :raw, %{})

    case ConfigApi.init(raw) do
      {:ok, api_state} ->
        state = %{
          api_state: api_state,
          mapping: config.mapping,
          queue_map: config.queue_map,
          agent_map: config.agent_map,
          sync_mapped_only: config.sync_mapped_only,
          interval_ms: Map.get(config, :sync_interval_ms, @default_interval_ms),
          synced: %{},
          alarmed: MapSet.new(),
          timer: nil
        }

        {:ok, schedule(state, 0)}

      {:error, reason} ->
        Logger.error(module: __MODULE__, message: "queuemetrics config sync refused its config: #{inspect(reason)}")
        {:stop, reason}
    end
  end

  @impl GenServer
  def handle_info(:sync, state) do
    {:noreply, state |> do_sync() |> schedule(state.interval_ms)}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl GenServer
  def handle_call(:status, _from, state) do
    {:reply,
     %{
       synced: map_size(state.synced),
       alarmed: MapSet.size(state.alarmed),
       interval_ms: state.interval_ms
     }, state}
  end

  # ── the sync ────────────────────────────────────────────────────────────────

  defp do_sync(state) do
    queues =
      case Queue.queues(nil) do
        list when is_list(list) -> list
        _ -> []
      end

    {desired, state} = desired_entities(queues, state)

    # push what is new or changed; a failure keeps the old fingerprint, so the
    # next interval retries it
    state =
      Enum.reduce(desired, state, fn {key, {entity, fingerprint}}, acc ->
        case Map.get(acc.synced, key) do
          ^fingerprint ->
            acc

          _ ->
            case ConfigApi.push_entity(acc.api_state, entity) do
              :ok ->
                %{acc | synced: Map.put(acc.synced, key, fingerprint)}

              {:error, reason} ->
                Logger.warning(
                  module: __MODULE__,
                  message:
                    "queuemetrics config sync: #{inspect(key)} not pushed (#{inspect(reason)}); " <>
                      "retried at the next interval"
                )

                acc
            end
        end
      end)

    # what left kelixip: logged, dropped from the tracking, never deleted on
    # QueueMetrics (v1 — see the moduledoc)
    gone = Map.keys(state.synced) -- Map.keys(desired)

    Enum.each(gone, fn key ->
      Logger.warning(
        module: __MODULE__,
        message:
          "queuemetrics config sync: #{inspect(key)} is gone from kelixip; " <>
            "not deleted on QueueMetrics (v1)"
      )
    end)

    %{state | synced: Map.drop(state.synced, gone)}
  end

  # The entities the mirror wants on QueueMetrics: one per queue, one per
  # agent (carrying the names of the queues it belongs to — a kelixip login is
  # global, `queue_log` associates an agent with a queue). `sync_mapped_only`
  # makes the mapping tables the authority: an unmapped entity alarms once and
  # is skipped — no wild creation.
  defp desired_entities(queues, state) do
    {queue_entities, agents, state} =
      Enum.reduce(queues, {%{}, %{}, state}, fn queue, {qents, agents, acc} ->
        token = "#{queue.slug}@#{queue.domain}"
        queue_name = QueueLog.queue_name({queue.domain, queue.slug}, state.mapping)

        if state.sync_mapped_only and not Map.has_key?(state.queue_map, token) do
          {qents, agents, alarm_once(acc, {:queue, token}, "queue #{token} is not in queue_map; not synced")}
        else
          qents =
            Map.put(qents, {:queue, queue_name}, {queue_entity(queue_name), queue_fingerprint(queue)})

          {agents, acc} =
            Enum.reduce(queue.members, {agents, acc}, fn member, {agents, acc} ->
              external? = Member.external?(member)
              agent_name = QueueLog.agent_name(member.aor, external?, state.mapping)

              if state.sync_mapped_only and not Map.has_key?(state.agent_map, member.aor) do
                {agents,
                 alarm_once(acc, {:agent, member.aor}, "agent #{member.aor} is not in agent_map; not synced")}
              else
                {_name, _external?, queue_names} =
                  Map.get(agents, member.aor, {agent_name, external?, []})

                {Map.put(agents, member.aor, {agent_name, external?, Enum.uniq([queue_name | queue_names])}),
                 acc}
              end
            end)

          {qents, agents, acc}
        end
      end)

    agent_entities =
      Map.new(agents, fn {aor, {name, _external?, queue_names}} ->
        {{:agent, name}, {agent_entity(name, queue_names), {aor, queue_names}}}
      end)

    {Map.merge(queue_entities, agent_entities), state}
  end

  defp queue_entity(name), do: %{"entity" => "queue", "action" => "set", "name" => name}

  defp agent_entity(name, queues),
    do: %{"entity" => "agent", "action" => "set", "name" => name, "queues" => queues}

  defp queue_fingerprint(queue) do
    {queue.domain, queue.slug, queue.strategy, queue.ring_timeout, queue.wrapup,
     Enum.map(queue.members, & &1.aor) |> Enum.sort()}
  end

  defp alarm_once(state, key, message) do
    if MapSet.member?(state.alarmed, key) do
      state
    else
      Logger.error(module: __MODULE__, message: "queuemetrics config sync alarm: #{message}")
      %{state | alarmed: MapSet.put(state.alarmed, key)}
    end
  end

  defp schedule(state, ms) do
    if state.timer, do: Process.cancel_timer(state.timer)
    %{state | timer: Process.send_after(self(), :sync, ms)}
  end
end
