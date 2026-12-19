defmodule Kelix.Mod.Queuemetrics do
  @moduledoc """
  The QueueMetrics exporter — design `docs/design/acd-queuemetric.md`.

  kelixip does not modify its distribution for QueueMetrics: the queue module
  emits internal events (`{:kelix_queue_call, …}`, `{:kelix_queue_agent, …}`,
  lots Q2/Q3), this module transforms them into `queue_log` lines
  (`Kelix.Mod.Queuemetrics.QueueLog`), buffers them in a bounded outbox
  (`Kelix.Mod.Queuemetrics.Outbox`) and one exporter process pushes them to
  QueueMetrics through a `Kelix.Mod.Queuemetrics.Sink` — by default a direct
  HTTP push to `jsonQLoaderApi.do` (`Kelix.Mod.Queuemetrics.Sink.HttpPush`).
  No Uniloader, no intermediate base, no shared file.

  **The export never slows the distribution** (invariant 1 of DESIGN-ACD.md):
  the service only casts lines into the outbox; the HTTP round-trips happen in
  the exporter's own process. **The state is read, not copied** (invariant 3):
  agent transitions are edge-detected by reading the agents table
  (`Kelix.Mod.Queue.Agents`) at each push, never recalculated here.

  ## Configuration

      [module.queuemetrics]
      url          = "https://qm.example.com/queuemetrics"   # required
      user         = "robot"                                 # required (basic auth)
      password     = "secret"                                # required, never logged
      token        = "partition1"                            # optional (partition)
      buffer_max   = 10000                                   # outbox bound
      retry_ms     = 1000                                    # first retry backoff
      retry_max_ms = 30000                                   # backoff cap
      alarm_after  = 5                                       # consecutive failures
      spill_file   = "/var/lib/kelixip/queuemetrics.outbox"  # optional overflow
      queue_map    = { "support@acd.example.com" = "support" }   # overrides
      agent_map    = { "alice@example.com" = "Agent/101" }       # overrides
      pause_codes  = { "autopause" = "11" }                      # overrides
      config_sync  = true                                    # mirror config (lot Q4)
      sink         = "Elixir.Kelix.Mod.Queuemetrics.Sink.HttpPush"

  `validate_config/1` refuses the block without `url`, `user` and `password`,
  and the module refuses to start without the `queue` module
  (`required_modules/0`). The exact ingestion contract of the deployed
  QueueMetrics is point ouvert 1 of the design (bloquant, to confirm with
  Loway): it is isolated in the sink, and only the sink changes when Q0
  answers.

  ## Control

      kelictl queuemetrics status

  Renders the outbox depth and high-water mark, the spilled/dropped counts,
  the exporter's last send and last error, and the alarm flags.
  """

  use GenServer
  @behaviour Kelix.Module
  require Logger

  alias Kelix.Mod.Queue
  alias Kelix.Mod.Queue.Agents
  alias Kelix.Mod.Queuemetrics.{ConfigSync, Exporter, Outbox, QueueLog}

  @config_keys ~w(url user password token buffer_max retry_ms retry_max_ms alarm_after
                  idle_ms spill_file queue_map agent_map pause_codes config_sync
                  sync_mapped_only sync_interval_ms sink timeout_ms)

  @default_buffer_max 10_000
  @default_retry_ms 1_000
  @default_retry_max_ms 30_000
  @default_alarm_after 5
  @default_idle_ms 200
  @default_timeout_ms 10_000
  @subscribe_retry_ms 1_000
  @default_sink "Elixir.Kelix.Mod.Queuemetrics.Sink.HttpPush"

  # ── Kelix.Module behaviour ───────────────────────────────────────────────────

  @impl Kelix.Module
  def child_spec(_name, config) do
    %{id: __MODULE__, type: :supervisor, start: {__MODULE__, :start_tree, [config]}}
  end

  @doc false
  def start_tree(config) do
    case parse(config) do
      {:ok, parsed} ->
        children =
          [
            {Outbox, [buffer_max: parsed.buffer_max, spill_file: parsed.spill_file]},
            {Exporter,
             [
               sink: parsed.sink,
               # the sink reads the raw block (string keys, as TOML decodes
               # it); :transport is the tests' injection point
               config: Map.put(config, :transport, Map.get(config, :transport)),
               retry_ms: parsed.retry_ms,
               retry_max_ms: parsed.retry_max_ms,
               alarm_after: parsed.alarm_after,
               idle_ms: parsed.idle_ms
             ]}
          ] ++
            if parsed.config_sync do
              [{ConfigSync, [config: parsed, raw: config]}]
            else
              []
            end ++
            [
              %{id: :service, start: {__MODULE__, :start_link, [parsed]}}
            ]
        Supervisor.start_link(children, strategy: :rest_for_one)

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl Kelix.Module
  def required_modules, do: ~w(queue)

  @impl Kelix.Module
  def validate_config(config) when is_map(config) do
    case Map.keys(config) -- @config_keys do
      [] ->
        case parse(config) do
          {:ok, _parsed} -> :ok
          {:error, reason} -> {:error, reason}
        end

      unknown ->
        {:error, "[module.queuemetrics]: unknown key(s) #{Enum.join(unknown, ", ")}"}
    end
  end

  def validate_config(_), do: {:error, "block must be a table"}

  @impl Kelix.Module
  def describe, do: %{version: "1.0", exports: []}

  @impl Kelix.Module
  def describe_control do
    [
      %{
        name: "status",
        rest: {:get, "/status"},
        rw: :r,
        args: [],
        render: %{
          kind: :detail,
          fields: ~w(depth buffer_max hwm spilled dropped alarm failures last_send last_error
                     agents_tracked sink config_sync subscribed)
        },
        help: "Show the QueueMetrics export state: outbox, last send, last error, alarms"
      }
    ]
  end

  @impl Kelix.Module
  def handle_control(command, args) when is_map(args) do
    Kelix.Module.safe_call(__MODULE__, {:control, command})
  end

  # ── config parsing ──────────────────────────────────────────────────────────

  # One reading of the block: validate_config/1 runs it (a typo is a boot-time
  # error, never a silent default) and start_tree/1 holds what it returns, so
  # validation and behaviour can never drift apart.
  defp parse(config) do
    with {:ok, url} <- req_string(config, "url"),
         {:ok, user} <- req_string(config, "user"),
         {:ok, password} <- req_string(config, "password"),
         {:ok, token} <- opt_string(config, "token"),
         {:ok, buffer_max} <- opt_pos_int(config, "buffer_max", @default_buffer_max),
         {:ok, retry_ms} <- opt_pos_int(config, "retry_ms", @default_retry_ms),
         {:ok, retry_max_ms} <- opt_pos_int(config, "retry_max_ms", @default_retry_max_ms),
         {:ok, alarm_after} <- opt_pos_int(config, "alarm_after", @default_alarm_after),
         {:ok, idle_ms} <- opt_pos_int(config, "idle_ms", @default_idle_ms),
         {:ok, timeout_ms} <- opt_pos_int(config, "timeout_ms", @default_timeout_ms),
         {:ok, spill_file} <- opt_string(config, "spill_file"),
         {:ok, queue_map} <- opt_str_map(config, "queue_map"),
         {:ok, agent_map} <- opt_str_map(config, "agent_map"),
         {:ok, pause_codes} <- opt_str_map(config, "pause_codes"),
         {:ok, config_sync} <- opt_bool(config, "config_sync", false),
         {:ok, sync_mapped_only} <- opt_bool(config, "sync_mapped_only", false),
         {:ok, sync_interval_ms} <- opt_pos_int(config, "sync_interval_ms", 60_000),
         {:ok, sink} <- opt_sink(config) do
      {:ok,
       %{
         url: url,
         user: user,
         password: password,
         token: token,
         buffer_max: buffer_max,
         retry_ms: retry_ms,
         retry_max_ms: retry_max_ms,
         alarm_after: alarm_after,
         idle_ms: idle_ms,
         timeout_ms: timeout_ms,
         spill_file: spill_file,
         queue_map: queue_map,
         agent_map: agent_map,
         pause_codes: pause_codes,
         config_sync: config_sync,
         sync_mapped_only: sync_mapped_only,
         sync_interval_ms: sync_interval_ms,
         sink: sink,
         mapping: %{queue_map: queue_map, agent_map: agent_map, pause_codes: pause_codes}
       }}
    end
  end

  defp req_string(config, key) do
    case Map.get(config, key) do
      v when is_binary(v) and v != "" -> {:ok, v}
      nil -> {:error, "[module.queuemetrics]: missing required `#{key}`"}
      _ -> {:error, "[module.queuemetrics]: `#{key}` must be a non-empty string"}
    end
  end

  defp opt_string(config, key) do
    case Map.get(config, key) do
      nil -> {:ok, nil}
      v when is_binary(v) -> {:ok, v}
      _ -> {:error, "[module.queuemetrics]: `#{key}` must be a string"}
    end
  end

  defp opt_pos_int(config, key, default) do
    case Map.get(config, key) do
      nil -> {:ok, default}
      n when is_integer(n) and n > 0 -> {:ok, n}
      _ -> {:error, "[module.queuemetrics]: `#{key}` must be a positive integer"}
    end
  end

  defp opt_bool(config, key, default) do
    case Map.get(config, key) do
      nil -> {:ok, default}
      v when is_boolean(v) -> {:ok, v}
      _ -> {:error, "[module.queuemetrics]: `#{key}` must be a boolean"}
    end
  end

  # An inline TOML table of string => string — the mapping tables.
  defp opt_str_map(config, key) do
    case Map.get(config, key) do
      nil ->
        {:ok, %{}}

      map when is_map(map) ->
        if Enum.all?(map, fn {k, v} -> is_binary(k) and is_binary(v) end) do
          {:ok, map}
        else
          {:error, "[module.queuemetrics]: `#{key}` must be a table of string => string"}
        end

      _ ->
        {:error, "[module.queuemetrics]: `#{key}` must be a table of string => string"}
    end
  end

  defp opt_sink(config) do
    case Map.get(config, "sink") do
      nil ->
        {:ok, Module.concat([@default_sink])}

      name when is_binary(name) and name != "" ->
        {:ok, Module.concat([name])}

      _ ->
        {:error, "[module.queuemetrics]: `sink` must be a module name string"}
    end
  end

  # ── service ─────────────────────────────────────────────────────────────────

  def start_link(config), do: GenServer.start_link(__MODULE__, config, name: __MODULE__)

  @impl GenServer
  def init(config) do
    state = %{
      config: config,
      mapping: config.mapping,
      # aor => %{logged_in, paused, wrapup, activity} — the last state this
      # module exported, for edge detection only; the state itself is read
      # from the agents table at every push (invariant 3)
      agents: %{},
      queue_mon: nil,
      subscribed?: false,
      retry_timer: nil
    }

    {:ok, subscribe(state), {:continue, :sync_agents}}
  end

  @impl GenServer
  def handle_continue(:sync_agents, state), do: {:noreply, sync_agents(state)}

  @impl GenServer
  def handle_call({:control, "status"}, _from, state) do
    {:reply, {:ok, status(state)}, state}
  end

  def handle_call({:control, command}, _from, state) do
    {:reply, {:error, {:unknown_command, command}}, state}
  end

  # ── the call events (lot Q2) ────────────────────────────────────────────────

  @impl GenServer
  def handle_info({:kelix_queue_call, key, event}, state) do
    external? = event_agent_external?(event)

    key
    |> QueueLog.call_lines(event, state.mapping, external?)
    |> Enum.each(&Outbox.push/1)

    {:noreply, state}
  end

  # ── the agent events (lot Q3) ───────────────────────────────────────────────

  def handle_info({:kelix_queue_agent, {:state_changed, %{aor: aor, at: at}}}, state) do
    {:noreply, agent_changed(state, aor, at)}
  end

  def handle_info({:kelix_queue_agent, {:autopause, _change} = event}, state) do
    emit_agent_event(state, event)
    {:noreply, state}
  end

  def handle_info({:kelix_queue_agent, {:unautopause, _change} = event}, state) do
    emit_agent_event(state, event)
    {:noreply, state}
  end

  # the queue module went away or came back: every subscription went with it
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{queue_mon: ref} = state) do
    Logger.warning(module: __MODULE__, message: "queue module down: export subscriptions lost, retrying")

    {:noreply, schedule_retry(%{state | queue_mon: nil, subscribed?: false})}
  end

  def handle_info(:resubscribe, state), do: {:noreply, state |> subscribe() |> sync_agents()}

  def handle_info(_msg, state), do: {:noreply, state}

  # ── agent state, read where it lives ───────────────────────────────────────

  # One row of the agents table changed. The transitions are edge-detected
  # against the last state THIS module exported — the row itself is read here,
  # never recalculated. A row that disappeared (the member was removed) simply
  # leaves the cache.
  defp agent_changed(state, aor, at) do
    case Agents.member(aor) do
      nil ->
        %{state | agents: Map.delete(state.agents, aor)}

      row ->
        current = %{
          logged_in: row.logged_in,
          paused: row.paused,
          wrapup: wrapup_active?(row),
          activity: row.activity
        }

        previous = Map.get(state.agents, aor, %{logged_in: false, paused: false, wrapup: false, activity: nil})
        external? = not is_nil(row.external)
        queues = member_queues(aor)

        previous
        |> transitions(current)
        |> Enum.each(fn kind ->
          kind
          |> QueueLog.transition_lines(aor, queues, at, state.mapping, external?)
          |> Enum.each(&Outbox.push/1)
        end)

        %{state | agents: Map.put(state.agents, aor, current)}
    end
  end

  # The transitions between two readings, in a fixed order so the lines a
  # login+pause produces are always login then pause.
  defp transitions(previous, current) do
    []
    |> then(fn acc ->
      cond do
        not previous.logged_in and current.logged_in -> [:login | acc]
        previous.logged_in and not current.logged_in -> [:logout | acc]
        true -> acc
      end
    end)
    |> then(fn acc ->
      cond do
        not previous.paused and current.paused ->
          code = if is_binary(current.activity), do: current.activity, else: "pause"
          [{:pause, code} | acc]

        previous.paused and not current.paused ->
          [:unpause | acc]

        true ->
          acc
      end
    end)
    |> then(fn acc ->
      cond do
        not previous.wrapup and current.wrapup -> [:wrapup_start | acc]
        previous.wrapup and not current.wrapup -> [:wrapup_stop | acc]
        true -> acc
      end
    end)
    |> Enum.reverse()
  end

  defp wrapup_active?(%{wrapup_until: until}) when is_integer(until),
    do: until > System.monotonic_time(:millisecond)

  defp wrapup_active?(_row), do: false

  # At (re)subscription: export the current state of every member, so
  # QueueMetrics learns the agents that were already logged in when this
  # module (re)started — the reprise story of the design. The cache is seeded
  # with what is emitted, so only real changes emit afterwards.
  defp sync_agents(%{subscribed?: false} = state), do: state

  defp sync_agents(state) do
    now = System.system_time(:second)

    Enum.reduce(Agents.members(), state, fn row, acc ->
      agent_changed(acc, row.aor, now)
    end)
  end

  # The queues an AOR is a member of — `queue_log` associates an agent with a
  # queue and a kelixip login is global, so a transition is emitted once per
  # member queue.
  defp member_queues(aor) do
    case Queue.queues(nil) do
      list when is_list(list) ->
        for q <- list, Enum.any?(q.members, &(&1.aor == aor)), do: {q.domain, q.slug}

      _ ->
        []
    end
  end

  defp emit_agent_event(state, {_kind, %{aor: aor}} = event) do
    external? = agent_external?(aor)

    event
    |> QueueLog.agent_lines(state.mapping, external?)
    |> Enum.each(&Outbox.push/1)
  end

  defp event_agent_external?({_kind, %{agent: aor}}) when is_binary(aor), do: agent_external?(aor)
  defp event_agent_external?(_event), do: false

  defp agent_external?(aor) do
    case Agents.member(aor) do
      %{external: external} when not is_nil(external) -> true
      _ -> false
    end
  end

  # ── subscription to the queue module ────────────────────────────────────────

  defp subscribe(state) do
    state = ensure_queue_mon(state)

    with :ok <- queue_subscribe(state, :calls),
         :ok <- queue_subscribe(state, :agents) do
      %{state | subscribed?: true, retry_timer: nil}
    else
      _ ->
        schedule_retry(%{state | subscribed?: false})
    end
  end

  defp queue_subscribe(_state, kind) do
    case Process.whereis(Queue) do
      nil ->
        {:error, :down}

      _pid ->
        case kind do
          :calls -> Queue.subscribe_call_events(self())
          :agents -> Queue.subscribe_agent_events(self())
        end
    end
  end

  defp ensure_queue_mon(%{queue_mon: nil} = state) do
    case Process.whereis(Queue) do
      nil -> state
      pid -> %{state | queue_mon: Process.monitor(pid)}
    end
  end

  defp ensure_queue_mon(state), do: state

  defp schedule_retry(%{retry_timer: nil} = state) do
    %{state | retry_timer: Process.send_after(self(), :resubscribe, @subscribe_retry_ms)}
  end

  defp schedule_retry(state), do: state

  # ── status ──────────────────────────────────────────────────────────────────

  defp status(state) do
    outbox = safe_status(Outbox)
    exporter = safe_status(Exporter)

    %{
      depth: outbox[:depth],
      buffer_max: outbox[:buffer_max],
      hwm: outbox[:hwm],
      spilled: outbox[:spilled],
      dropped: outbox[:dropped],
      alarm: (outbox[:alarm] || exporter[:alarm] || false),
      failures: exporter[:failures],
      last_send: exporter[:last_send],
      last_error: exporter[:last_error],
      agents_tracked: map_size(state.agents),
      sink: inspect(state.config.sink),
      config_sync: state.config.config_sync,
      subscribed: state.subscribed?
    }
  end

  defp safe_status(module) do
    if Process.whereis(module), do: module.status(), else: []
  rescue
    _ -> []
  catch
    :exit, _ -> []
  end
end
