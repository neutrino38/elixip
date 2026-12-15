defmodule Kelix.InstancePool do
  @moduledoc """
  Shared instance factory: quota + spawn + monitoring + cooperative-shutdown,
  keyed by `(domain, function)` (design §4.2, §16 #1). Generalizes the machinery
  of `Elixip.ScenarioUAS` to multi-domain, script-per-rule dispatch — the
  `Kelix.Router` callbacks resolve a request then hand it here.

  On `accept/4`: enforce the per-domain `max_calls` then the server `max_calls`
  (503 beyond), check out the script's current version from `Kelix.ScriptRegistry`
  (refcount++), spawn one monitored scenario instance
  (`SIP.Scenario.Runner.spawn_uas_instance/2`) and reply `{:accept, pid}`. When an
  instance ends (`:DOWN`) its slot is freed and the script version checked back in.

  A chat route may carry a **conversation** (chat-basic-plan, C3b): the MESSAGE
  then goes to the live instance registered under its key, if there is one, and
  spawns and registers one otherwise. Both happen inside one call of this
  process, which is what makes the lookup-or-spawn atomic — two MESSAGEs of one
  conversation arriving together start one instance, not two. A conversation
  holds one quota slot whatever the number of its messages, counts them for the
  monitor row, and ends after `idle_timeout` seconds with no MESSAGE in (routed
  here) or out (`{:conversation, :activity, pid}`, sent by the instance's
  `send_page`): its key is forgotten **first**, then the instance is told
  `{:conversation, :idle}` — so a MESSAGE arriving meanwhile starts a new
  conversation rather than reaching one on its way out. When the conversation
  came in on a connected transport (TCP, TLS, WSS), that connection is watched
  too (chat-basic-plan, C3c): if it drops, the key is forgotten the same way and
  the instance is told `{:conversation, :transport_down}` — the next MESSAGE
  comes over a new flow, and is a new conversation.

  A conversation can also **hibernate** (C3d): its instance asks, through
  `hibernate/1`, to be set aside — `{:conversation, :hibernate, pid, snapshot}`,
  a call — and this process hands the snapshot to the `conversation` module
  under `(domain, rule, From, To)`, the key without its flow, then forgets the
  live key. When a MESSAGE finds no live instance, the module is asked for a
  hibernated one on those four; if there is one, the script is spawned **at the
  state it named**, with the data it kept — the router wakes it, whatever flow
  the waking MESSAGE came over.

  Also the live half of `Kelix.Control.subscribe_monitor/1`: subscribes to
  `FSL.Monitor` once at boot and re-joins its pushes with its own rows
  (`join_row/2`, the same join `Kelix.Control.monitor/0` runs on every read),
  forwarding `{:kelix_monitor, {:upsert, row}}` / `{:remove, id}` to whoever
  called `subscribe_monitor/1`.

  Also the active-calls half of `Kelix.Control.subscribe_domain_counters/1`:
  `per_domain` changes on every `accept/4` and every instance's `:DOWN`, and
  each change is pushed as `{:kelix_domain_counter, domain, :active_calls,
  count}` to whoever called `subscribe_domain_counters/1` — same subscriber
  bookkeeping as the monitor subscription, kept in its own set since a
  subscriber may want one push without the other.
  """
  use GenServer
  require Logger

  alias Kelix.{ScriptRegistry, Config}

  @type route :: %{
          required(:domain) => String.t(),
          required(:function) => atom,
          required(:script) => String.t(),
          required(:max_calls) => pos_integer | nil,
          optional(:version) => non_neg_integer,
          optional(:conversation) =>
            %{
              key: Kelix.Conversations.key(),
              idle_timeout: pos_integer,
              connection: pid | nil
            }
            | nil
        }

  # instances:    ref => %{id, pid, dialog_id, domain, function, script, version,
  #                        conversation}, plus messages / idle_ms / last_activity
  #               for a conversation
  # conversations: conversation key => instance ref, while the conversation lives
  # connections:  monitor ref on a conversation's connected transport => instance ref
  # per_domain:   domain => active count
  # next_id:      monotonic id handed to each instance (stable handle for `shutdown/1`)
  # monitor_subs: MapSet(pid) subscribed via `subscribe_monitor/1`
  # monitor_mons: monitor_ref => subscriber pid, so a dead/disconnected subscriber
  #               is dropped without an explicit `unsubscribe_monitor/1`
  # counter_subs / counter_mons: same bookkeeping, for `subscribe_domain_counters/1`
  # removed:      domain => the `Kelix.Domains` version that no longer has it
  defstruct instances: %{},
            conversations: %{},
            connections: %{},
            per_domain: %{},
            total_active: 0,
            next_id: 1,
            counters: %{started: 0, succeeded: 0, aborted: 0, failed: 0, rejected_quota: 0},
            monitor_subs: MapSet.new(),
            monitor_mons: %{},
            counter_subs: MapSet.new(),
            counter_mons: %{},
            removed: %{}

  # The three call-shape columns default to a value, not to a blank — same
  # defaults and rationale as `FSL.Monitor`'s own, for the row it
  # has nothing on (a scenario that only just appeared, or one the monitor lost).
  @empty_fsm %{
    scenario: "",
    state: "",
    event: "",
    command: "",
    account: "",
    medias: "n/a",
    mediaserver: "none",
    outbound: "n/a",
    # the instance's journal is on right now (kelictl debug, kelescope)
    traced: false
  }

  @fsm_keys [
    :scenario,
    :state,
    :event,
    :command,
    :account,
    :medias,
    :mediaserver,
    :outbound,
    :traced
  ]

  # ── API ──────────────────────────────────────────────────────────────────────

  def start_link(opts \\ []), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Reserve a slot and spawn an instance for `route`. `{:accept, pid}` / `{:reject, code, reason}`."
  @spec accept(route, pid | nil, map, keyword) :: {:accept, pid} | {:reject, integer, String.t()}
  def accept(route, dialog_id, req, overrides \\ []),
    do: GenServer.call(__MODULE__, {:accept, route, dialog_id, req, overrides})

  @doc """
  Reserve a slot and spawn an instance **no SIP request started** — a script run on
  demand (`Kelix.Control.run_script/3`). Everything else is `accept/4`'s: the same
  quotas (`503` beyond), the same versioned checkout, the same monitor row, the same
  cooperative shutdown. The instance has no dialog and no inbound request; `args`
  seeds its appdata under `:run_args`, where the script reads what it was asked to do.

  `{:ok, %{id: id, pid: pid}}` — `id` being the handle `kelictl stop` and the monitor
  use — or `{:reject, code, reason}`.
  """
  @spec launch(route, map, keyword) ::
          {:ok, %{id: pos_integer, pid: pid}} | {:reject, integer, String.t()}
  def launch(route, args, overrides \\ []) when is_map(args),
    do: GenServer.call(__MODULE__, {:launch, route, args, overrides})

  @doc "Runtime counters (for --monitor / status / tests)."
  def stats(), do: GenServer.call(__MODULE__, :stats)

  @doc "Cooperatively shut down every running instance."
  def shutdown_all(reason \\ :node_shutdown),
    do: GenServer.cast(__MODULE__, {:shutdown_all, reason})

  @doc """
  Cooperatively shut down every instance of `domain`, which the `Kelix.Domains`
  snapshot `version` no longer has. Returns how many were asked to stop.

  A route resolved from an older snapshot can still reach `accept/4` or
  `launch/3` after this call; it is answered 404, as the new snapshot would have
  answered it. A route resolved from `version` or later is a domain created again
  under that name, and runs.
  """
  @spec shutdown_domain(String.t(), term, non_neg_integer) :: non_neg_integer
  def shutdown_domain(domain, reason, version),
    do: GenServer.call(__MODULE__, {:shutdown_domain, domain, reason, version})

  @doc "Running instances, one row per instance (for `Kelix.Control` / status / CLI)."
  @spec list() :: [
          %{id: pos_integer, pid: pid, domain: String.t(), function: atom, script: String.t()}
        ]
  def list(), do: GenServer.call(__MODULE__, :list)

  @doc "Cooperatively shut down one instance by its `id` (from `list/0`). `:ok` / `{:error, :not_found}`."
  @spec shutdown(pos_integer, term) :: :ok | {:error, :not_found}
  def shutdown(id, reason \\ :operator), do: GenServer.call(__MODULE__, {:shutdown, id, reason})

  @doc """
  Turn the sequence journal of one running instance on (`:on`) or write it out
  now (`:off`) — `{:scenario_ctl, :journal, op}`, which every `on_events` wait
  takes without leaving it. `:ok` / `{:error, :not_found}`.
  """
  @spec journal(pos_integer, :on | :off) :: :ok | {:error, :not_found}
  def journal(id, op) when op in [:on, :off], do: GenServer.call(__MODULE__, {:journal, id, op})

  @doc """
  Subscribe `pid` to live joined rows **and return the snapshot** — the
  sanctioned entry point is `Kelix.Control.subscribe_monitor/1`, which is now
  this one call. `pid` gets `{:kelix_monitor, {:upsert, row}}` (rows in
  `monitor/0`'s shape) as an instance appears or its FSM fields change, and
  `{:kelix_monitor, {:remove, id}}` when it ends. `pid` is monitored, so a dead
  or disconnected subscriber is dropped on its own.

  Registering and snapshotting in one call is what closes the window: a change
  landing between two separate calls would have to arrive as a push *and* in the
  snapshot to be safe, and that only holds for one of the two orders. One call
  has no order to get wrong. `FSL.Monitor.subscribe/1` states the same contract
  one layer down, which is where the FSM half of these rows comes from.
  """
  @spec subscribe_monitor(pid()) :: [map]
  def subscribe_monitor(pid), do: GenServer.call(__MODULE__, {:subscribe_monitor, pid})

  @doc "Stop a subscription started by `subscribe_monitor/1`."
  @spec unsubscribe_monitor(pid()) :: :ok
  def unsubscribe_monitor(pid), do: GenServer.call(__MODULE__, {:unsubscribe_monitor, pid})

  @doc """
  Subscribe `pid` to active-calls-per-domain changes — the sanctioned entry
  point is `Kelix.Control.subscribe_domain_counters/1`. `pid` gets
  `{:kelix_domain_counter, domain, :active_calls, count}` each time a domain's
  active-call count changes; monitored like `subscribe_monitor/1`.
  """
  @spec subscribe_domain_counters(pid()) :: :ok
  def subscribe_domain_counters(pid), do: GenServer.call(__MODULE__, {:subscribe_counters, pid})

  @doc "Stop a subscription started by `subscribe_domain_counters/1`."
  @spec unsubscribe_domain_counters(pid()) :: :ok
  def unsubscribe_domain_counters(pid),
    do: GenServer.call(__MODULE__, {:unsubscribe_counters, pid})

  @doc """
  Join one `list/0` row with its `FSL.Monitor.calls/0` entry (`nil` when
  there is none yet, or a sub-FSM slot the pool does not key on — see
  `Kelix.Control.monitor/0`). Public so this module can run the join live, once
  per pushed change, instead of `Kelix.Control.monitor/0` re-reading everything.
  """
  @spec join_row(map, map | nil) :: map
  def join_row(row, nil), do: Map.merge(row, @empty_fsm)

  def join_row(row, fsm_entry),
    do: Map.merge(row, Map.merge(@empty_fsm, Map.take(fsm_entry, @fsm_keys)))

  # ── GenServer ────────────────────────────────────────────────────────────────

  @impl true
  def init(_opts) do
    FSL.Monitor.subscribe(self())
    {:ok, %__MODULE__{}}
  end

  @impl true
  def handle_call({:accept, route, dialog_id, req, overrides}, _from, state) do
    case live_conversation(state, Map.get(route, :conversation)) do
      {ref, inst} -> join_conversation(state, ref, inst)
      nil -> reserve_and_spawn(state, route, dialog_id, req, overrides)
    end
  end

  def handle_call({:launch, route, args, overrides}, _from, state) do
    case reserve_and_spawn(state, route, nil, nil, overrides, appdata: %{run_args: args}) do
      {:reply, {:accept, pid}, state} ->
        %{id: id} = Enum.find(Map.values(state.instances), &(&1.pid == pid))
        {:reply, {:ok, %{id: id, pid: pid}}, state}

      reject ->
        reject
    end
  end

  def handle_call(:stats, _from, state), do: {:reply, stats_map(state), state}

  # `hibernate/1`, from the instance itself: keep the snapshot in the
  # `conversation` module, then forget the live key so nothing more is routed
  # to an instance about to end. The module answers the TTL it granted.
  def handle_call({:conversation, :hibernate, pid, snapshot}, _from, state) do
    case Enum.find(state.instances, fn {_r, i} -> i.pid == pid and i.conversation != nil end) do
      nil ->
        {:reply, {:error, :not_a_conversation}, state}

      {ref, inst} ->
        key = Kelix.Conversations.hibernation_key(inst.conversation)

        reply =
          Kelix.ModuleRegistry.facade(
            "conversation",
            :hibernate,
            [key, Map.put(snapshot, :script, inst.script)],
            {:error, :no_conversation_module}
          )

        case reply do
          {:ok, ttl} ->
            Logger.info(
              module: __MODULE__,
              message:
                "instance #{inst.id}: conversation #{Kelix.Conversations.label(inst.conversation)} " <>
                  "hibernated at #{inspect(snapshot.resume)} for #{ttl} s"
            )

            {:reply, reply, forget_conversation(state, ref, inst)}

          _refused ->
            {:reply, reply, state}
        end
    end
  end

  def handle_call(:list, _from, state) do
    rows = for {_ref, i} <- state.instances, do: to_list_row(i)
    {:reply, Enum.sort_by(rows, & &1.id), state}
  end

  def handle_call({:shutdown, id, reason}, _from, state) do
    case Enum.find(Map.values(state.instances), &(&1.id == id)) do
      nil ->
        {:reply, {:error, :not_found}, state}

      inst ->
        send(inst.pid, {:scenario_ctl, :shutdown, reason})
        {:reply, :ok, state}
    end
  end

  def handle_call({:shutdown_domain, domain, reason, version}, _from, state) do
    stopped =
      for {_ref, %{domain: ^domain, pid: pid}} <- state.instances do
        send(pid, {:scenario_ctl, :shutdown, reason})
      end

    {:reply, length(stopped), %{state | removed: Map.put(state.removed, domain, version)}}
  end

  def handle_call({:journal, id, op}, _from, state) do
    case find_instance(state, id) do
      nil ->
        {:reply, {:error, :not_found}, state}

      inst ->
        send(inst.pid, {:scenario_ctl, :journal, op})
        {:reply, :ok, state}
    end
  end

  def handle_call({:subscribe_monitor, pid}, _from, state) do
    state =
      if MapSet.member?(state.monitor_subs, pid) do
        state
      else
        ref = Process.monitor(pid)

        %{
          state
          | monitor_subs: MapSet.put(state.monitor_subs, pid),
            monitor_mons: Map.put(state.monitor_mons, ref, pid)
        }
      end

    {:reply, joined_rows(state), state}
  end

  def handle_call({:unsubscribe_monitor, pid}, _from, state) do
    {:reply, :ok, drop_monitor_sub(state, pid)}
  end

  def handle_call({:subscribe_counters, pid}, _from, state) do
    if MapSet.member?(state.counter_subs, pid) do
      {:reply, :ok, state}
    else
      ref = Process.monitor(pid)

      state = %{
        state
        | counter_subs: MapSet.put(state.counter_subs, pid),
          counter_mons: Map.put(state.counter_mons, ref, pid)
      }

      {:reply, :ok, state}
    end
  end

  def handle_call({:unsubscribe_counters, pid}, _from, state) do
    {:reply, :ok, drop_counter_sub(state, pid)}
  end

  @impl true
  def handle_cast({:shutdown_all, reason}, state) do
    broadcast_shutdown(state, reason)
    {:noreply, state}
  end

  @impl true
  # instance terminated: free its slot + check the script version back in
  def handle_info({:DOWN, ref, :process, pid, reason}, state) do
    case Map.pop(state.instances, ref) do
      {nil, _} when is_map_key(state.connections, ref) ->
        {:noreply, connection_down(state, ref)}

      {nil, _} ->
        {:noreply, state |> drop_monitor_sub_by_ref(ref) |> drop_counter_sub_by_ref(ref)}

      {inst, instances} ->
        ScriptRegistry.checkin(inst.script, inst.version)
        # Free the FSM monitor row (and those of any spawn_fsm children) — otherwise
        # a busy registrar accumulates one row per registration, forever. Also the
        # signal `subscribe_monitor/1`'s subscribers get told this row is gone
        # (`{:fsl_monitor, {:cleared, _}}` below).
        FSL.Monitor.clear(inst.id)

        Logger.debug(
          module: __MODULE__,
          message: "instance #{inspect(pid)} ended (#{inspect(reason)})"
        )

        per_domain = dec(state.per_domain, inst.domain)
        state = forget_conversation(state, ref, inst)

        state = %{
          state
          | instances: instances,
            per_domain: per_domain,
            total_active: state.total_active - 1
        }

        broadcast_counter(state, inst.domain, :active_calls, Map.get(per_domain, inst.domain, 0))

        {:noreply, state}
    end
  end

  # `SIP.Scenario.Monitor` pushes (subscribed to at init/1): re-join with our own
  # row and forward to whoever called `subscribe_monitor/1`.
  def handle_info({:fsl_monitor, {:updated, slot, fsm_row}}, state) do
    with true <- is_integer(slot),
         inst when not is_nil(inst) <- find_instance(state, slot) do
      broadcast_monitor(state, {:upsert, join_row(to_list_row(inst), fsm_row)})
    end

    {:noreply, state}
  end

  # A {parent_slot, name} sub-FSM slot is not a row of ours (`monitor/0` does not
  # surface it either) — nothing to remove.
  def handle_info({:fsl_monitor, {:cleared, slot}}, state) do
    if is_integer(slot), do: broadcast_monitor(state, {:remove, slot})
    {:noreply, state}
  end

  # outcome notification from the instance finalizer (slot already freed by :DOWN)
  def handle_info({:child_exit, _name, outcome, _reason}, state) do
    key =
      case outcome do
        :success -> :succeeded
        :aborted -> :aborted
        _ -> :failed
      end

    Kelix.Metrics.Emit.instance_ended(key)
    {:noreply, bump(state, key)}
  end

  # A conversation's idle deadline. Activity since the timer was armed pushes it
  # back — re-armed for what is left, rather than cancelled and re-armed on every
  # message. Past it, the key is forgotten before the instance is told, so the
  # next MESSAGE starts a new conversation instead of reaching one that is ending.
  def handle_info({:conversation_idle, ref}, state) do
    case Map.get(state.instances, ref) do
      %{conversation: key, idle_ms: idle_ms, last_activity: last} = inst when key != nil ->
        case idle_ms - (now_ms() - last) do
          left when left > 0 ->
            Process.send_after(self(), {:conversation_idle, ref}, left)
            {:noreply, state}

          _elapsed ->
            Logger.info(
              module: __MODULE__,
              message:
                "instance #{inst.id}: conversation #{Kelix.Conversations.label(key)} idle " <>
                  "after #{inst.messages} message(s)"
            )

            send(inst.pid, {:conversation, :idle})
            {:noreply, forget_conversation(state, ref, inst)}
        end

      _gone ->
        {:noreply, state}
    end
  end

  # A page the instance sent: activity, as much as a MESSAGE it received.
  def handle_info({:conversation, :activity, pid}, state) do
    case Enum.find(state.instances, fn {_ref, i} -> i.pid == pid and i.conversation != nil end) do
      {ref, inst} ->
        instances = Map.put(state.instances, ref, %{inst | last_activity: now_ms()})
        {:noreply, %{state | instances: instances}}

      nil ->
        {:noreply, state}
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(reason, state) do
    broadcast_shutdown(state, reason)
    :ok
  end

  # ── internals ────────────────────────────────────────────────────────────────

  # `run_opts` go to the instance on top of the pool's own — the appdata seed of a
  # launched script, nothing for a routed request.
  defp reserve_and_spawn(state, route, dialog_id, req, overrides, run_opts \\ []) do
    %{domain: domain, function: function, script: script, max_calls: dmax} = route
    server_max = server_max_calls()

    cond do
      removed?(state, route) ->
        {:reply, {:reject, 404, "Not Found"}, state}

      is_integer(server_max) and state.total_active >= server_max ->
        Logger.warning(module: __MODULE__, message: "server max_calls #{server_max} reached; 503")
        {:reply, {:reject, 503, "Service Unavailable"}, bump(state, :rejected_quota)}

      is_integer(dmax) and Map.get(state.per_domain, domain, 0) >= dmax ->
        Logger.warning(
          module: __MODULE__,
          message: "domain #{domain} max_calls #{dmax} reached; 503"
        )

        {:reply, {:reject, 503, "Service Unavailable"}, bump(state, :rejected_quota)}

      true ->
        spawn_instance(
          state,
          route,
          function,
          domain,
          script,
          dialog_id,
          req,
          overrides,
          run_opts
        )
    end
  end

  # ── conversations (chat-basic-plan, C3b) ─────────────────────────────────────

  # The instance holding this conversation, if it is still there to take a
  # MESSAGE. `alive?` covers the instance whose `:DOWN` is still in our mailbox.
  defp live_conversation(_state, nil), do: nil

  defp live_conversation(state, %{key: key}) do
    with ref when is_reference(ref) <- Map.get(state.conversations, key),
         %{pid: pid} = inst <- Map.get(state.instances, ref),
         true <- Process.alive?(pid) do
      {ref, inst}
    else
      _ -> nil
    end
  end

  # Another MESSAGE of a live conversation: no quota, no spawn — the dialog layer
  # hands it to the instance as it would to a new one.
  defp join_conversation(state, ref, inst) do
    inst = %{inst | messages: inst.messages + 1, last_activity: now_ms()}
    state = %{state | instances: Map.put(state.instances, ref, inst)}

    Logger.debug(
      module: __MODULE__,
      message:
        "instance #{inst.id}: message #{inst.messages} of conversation " <>
          Kelix.Conversations.label(inst.conversation)
    )

    broadcast_monitor(state, {:upsert, join_row(to_list_row(inst), fsm_entry(inst.id))})
    {:reply, {:accept, inst.pid}, state}
  end

  # A new instance for a conversation: is there one set aside on its parties? If
  # so, it is taken — the module forgets it — and the script starts where it
  # stopped, with what it kept. Asked only once a slot and the script are secured,
  # so a refusal (503, 500) does not lose it.
  defp wake_conversation(%{conversation: %{key: key}}, id) do
    case Kelix.ModuleRegistry.facade(
           "conversation",
           :wake,
           [Kelix.Conversations.hibernation_key(key)],
           :none
         ) do
      {:ok, %{resume: resume, data: data}} ->
        Logger.info(
          module: __MODULE__,
          message:
            "instance #{id}: conversation #{Kelix.Conversations.label(key)} woken " <>
              "at #{inspect(resume)}"
        )

        [start_state: resume, appdata: data]

      _none ->
        []
    end
  end

  defp wake_conversation(_route, _id), do: []

  # What a spawned instance carries when it serves a conversation, and the
  # registration that makes the next MESSAGE find it.
  defp register_conversation(state, inst, _ref, nil), do: {state, inst}

  defp register_conversation(state, inst, ref, %{key: key, idle_timeout: idle} = conv) do
    idle_ms = idle * 1_000
    Process.send_after(self(), {:conversation_idle, ref}, idle_ms)

    # A connected flow can drop under the conversation; a UDP one cannot.
    {connections, connection_mon} =
      case Map.get(conv, :connection) do
        pid when is_pid(pid) ->
          mon = Process.monitor(pid)
          {Map.put(state.connections, mon, ref), mon}

        nil ->
          {state.connections, nil}
      end

    inst =
      Map.merge(inst, %{
        conversation: key,
        messages: 1,
        idle_ms: idle_ms,
        last_activity: now_ms(),
        connection_mon: connection_mon
      })

    {%{state | conversations: Map.put(state.conversations, key, ref), connections: connections},
     inst}
  end

  defp forget_conversation(state, ref, %{conversation: key} = inst) when key != nil do
    state = forget_connection(state, Map.get(inst, :connection_mon))

    case Map.get(state.conversations, key) do
      ^ref -> %{state | conversations: Map.delete(state.conversations, key)}
      _other -> state
    end
  end

  defp forget_conversation(state, _ref, _inst), do: state

  defp forget_connection(state, nil), do: state

  defp forget_connection(state, mon) do
    Process.demonitor(mon, [:flush])
    %{state | connections: Map.delete(state.connections, mon)}
  end

  # The connected transport a conversation came in on is gone. The key goes first,
  # as on idle: the sender's next MESSAGE arrives over a new flow and must start a
  # new conversation — challenged, since nothing proves it is the same sender.
  defp connection_down(state, mon) do
    {inst_ref, connections} = Map.pop(state.connections, mon)
    state = %{state | connections: connections}

    case Map.get(state.instances, inst_ref) do
      %{conversation: key} = inst when key != nil ->
        Logger.info(
          module: __MODULE__,
          message:
            "instance #{inst.id}: conversation #{Kelix.Conversations.label(key)} " <>
              "lost its transport after #{inst.messages} message(s)"
        )

        send(inst.pid, {:conversation, :transport_down})
        forget_conversation(state, inst_ref, %{inst | connection_mon: nil})

      _gone ->
        state
    end
  end

  defp now_ms(), do: System.monotonic_time(:millisecond)

  # The FSM half of one row, for a push that is not the FSM's own.
  defp fsm_entry(slot) do
    case FSL.Monitor.calls() do
      rows when is_list(rows) -> Enum.find(rows, &(&1.slot == slot))
      _other -> nil
    end
  catch
    :exit, _ -> nil
  end

  defp spawn_instance(state, route, function, domain, script, dialog_id, req, overrides, run_opts) do
    case ScriptRegistry.checkout(script) do
      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message: "cannot load script #{inspect(script)}: #{inspect(reason)}"
        )

        {:reply, {:reject, 500, "Server Internal Error"}, state}

      {:ok, module, version} ->
        id = state.next_id
        {overrides, journal_origin} = debug_trigger(domain, script, req, overrides, id)

        {pid, ref} =
          SIP.Scenario.Runner.spawn_uas_instance(
            module,
            [
              dialog_pid: dialog_id,
              parent_pid: self(),
              inbound_request: req,
              config_overrides: overrides,
              # Key the FSM monitor row on OUR id rather than the instance pid, so
              # `Kelix.Control.monitor/0` can join the two views — and so a
              # `spawn_fsm` child sorts right under its parent ({id, name}).
              slot_id: id
            ] ++ wake_conversation(route, id) ++ run_opts
          )

        inst = %{
          id: id,
          pid: pid,
          dialog_id: dialog_id,
          domain: domain,
          function: function,
          script: script,
          version: version,
          conversation: nil,
          journal_origin: journal_origin
        }

        {state, inst} = register_conversation(state, inst, ref, Map.get(route, :conversation))

        state2 = %{
          state
          | instances: Map.put(state.instances, ref, inst),
            per_domain: Map.update(state.per_domain, domain, 1, &(&1 + 1)),
            total_active: state.total_active + 1,
            next_id: id + 1
        }

        # INFO, not debug, and it names the *module*: the script name comes from the
        # dial plan, the module is what actually runs. Two scripts that declare the
        # same `defmodule` compile to the same versioned BEAM module, so the two
        # differ — and that is the only place it shows.
        Logger.info(
          module: __MODULE__,
          message:
            "instance #{id}: #{function} on #{domain} script #{script} " <>
              "running #{inspect(module)} (v#{version}) → #{inspect(pid)}"
        )

        # A new row can show up before its first FSM report (design doc, "push
        # mechanism"): no fsm entry yet, so it degrades to the empty FSM columns.
        broadcast_monitor(state2, {:upsert, join_row(to_list_row(inst), nil)})
        broadcast_counter(state2, domain, :active_calls, Map.get(state2.per_domain, domain))

        {:reply, {:accept, pid}, bump(state2, :started)}
    end
  end

  # A debug trigger (debug-triggers-plan.md): asked once the slot and the script
  # are secured — a request answered 404/503/500 above consumed nothing — and
  # right before the spawn. A matching run starts with its journal on from the
  # first state (`debug: true`, FSL.Runner), the request that started it included.
  defp debug_trigger(domain, script, req, overrides, id) do
    case Kelix.DebugTriggers.claim(domain, script, req) do
      {:journal, rule} ->
        Logger.info(
          module: __MODULE__,
          message:
            "debug trigger #{domain}/#{script}: instance #{id} journaled " <>
              "(#{rule.remaining}/#{rule.total} runs left)"
        )

        {Keyword.put(overrides, :debug, true), :rule}

      :no ->
        {overrides, nil}
    end
  end

  # The snapshot `subscribe_monitor/1` answers with: this pool's rows joined with
  # the FSM view. Reading `FSL.Monitor` from inside a call of ours is safe — that
  # registry reads its own state and calls nobody — and subscribing is rare
  # enough that blocking the pool for one read costs nothing a caller will see.
  defp joined_rows(state) do
    fsm =
      case FSL.Monitor.calls() do
        rows when is_list(rows) -> Map.new(rows, &{&1.slot, &1})
        _other -> %{}
      end

    for inst <- Map.values(state.instances) do
      join_row(to_list_row(inst), Map.get(fsm, inst.id))
    end
  end

  # A conversation shows as one instance, with the number of its messages.
  defp to_list_row(%{conversation: key} = i) when key != nil,
    do: Map.put(base_row(i), :messages, i.messages)

  defp to_list_row(i), do: base_row(i)

  defp base_row(i) do
    row = %{id: i.id, pid: i.pid, domain: i.domain, function: i.function, script: i.script}

    # Only on a run a debug trigger journals: `Kelix.Traces` files its journal
    # under `origin: :rule`, every other one is the operator's.
    case Map.get(i, :journal_origin) do
      nil -> row
      origin -> Map.put(row, :journal_origin, origin)
    end
  end

  defp find_instance(state, id), do: Enum.find(Map.values(state.instances), &(&1.id == id))

  defp broadcast_monitor(state, msg) do
    for pid <- state.monitor_subs, do: send(pid, {:kelix_monitor, msg})
    :ok
  end

  defp broadcast_counter(state, domain, kind, count) do
    for pid <- state.counter_subs, do: send(pid, {:kelix_domain_counter, domain, kind, count})
    :ok
  end

  defp drop_counter_sub(state, pid) do
    case Enum.find(state.counter_mons, fn {_ref, p} -> p == pid end) do
      nil ->
        state

      {ref, _pid} ->
        Process.demonitor(ref, [:flush])

        %{
          state
          | counter_subs: MapSet.delete(state.counter_subs, pid),
            counter_mons: Map.delete(state.counter_mons, ref)
        }
    end
  end

  defp drop_counter_sub_by_ref(state, ref) do
    case Map.pop(state.counter_mons, ref) do
      {nil, _} ->
        state

      {pid, mons} ->
        %{state | counter_mons: mons, counter_subs: MapSet.delete(state.counter_subs, pid)}
    end
  end

  defp drop_monitor_sub(state, pid) do
    case Enum.find(state.monitor_mons, fn {_ref, p} -> p == pid end) do
      nil ->
        state

      {ref, _pid} ->
        Process.demonitor(ref, [:flush])

        %{
          state
          | monitor_subs: MapSet.delete(state.monitor_subs, pid),
            monitor_mons: Map.delete(state.monitor_mons, ref)
        }
    end
  end

  defp drop_monitor_sub_by_ref(state, ref) do
    case Map.pop(state.monitor_mons, ref) do
      {nil, _} ->
        state

      {pid, mons} ->
        %{state | monitor_mons: mons, monitor_subs: MapSet.delete(state.monitor_subs, pid)}
    end
  end

  defp broadcast_shutdown(state, reason) do
    Enum.each(state.instances, fn {_ref, %{pid: pid}} ->
      send(pid, {:scenario_ctl, :shutdown, reason})
    end)
  end

  defp removed?(state, %{domain: domain} = route) do
    case {Map.get(route, :version), Map.get(state.removed, domain)} do
      {resolved, removed} when is_integer(resolved) and is_integer(removed) -> resolved < removed
      _ -> false
    end
  end

  defp server_max_calls() do
    case Process.whereis(Config) do
      nil -> nil
      _ -> Config.current().max_calls
    end
  end

  defp bump(state, key), do: %{state | counters: Map.update!(state.counters, key, &(&1 + 1))}
  defp dec(map, domain), do: Map.update(map, domain, 0, &max(&1 - 1, 0))

  defp stats_map(state),
    do: Map.merge(%{active: state.total_active, per_domain: state.per_domain}, state.counters)
end
