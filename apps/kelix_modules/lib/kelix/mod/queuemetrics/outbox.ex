defmodule Kelix.Mod.Queuemetrics.Outbox do
  @moduledoc """
  The bounded outbox of `docs/design/acd-queuemetric.md` (lot Q1): the buffer
  between the queue events and the QueueMetrics push, so the export **never
  slows nor blocks the distribution** (invariant 1 of DESIGN-ACD.md) — the
  module service only casts a line here, and the exporter drains it at its own
  pace.

  Entries are `{seq, line}` — `seq` a monotone integer, `line` a `queue_log`
  line already formatted by `Kelix.Mod.Queuemetrics.QueueLog`. The exporter
  reads the head with `peek/0` and removes it with `ack/1` only once the sink
  accepted it: at-least-once, in order, one writer (decisions 2 and 3).

  ## Saturation — never a silent loss (decision 4)

  The memory queue holds `buffer_max` entries. A push to a full outbox:

    * with `spill_file` set — appends the entry to the file
      (`/var/lib/kelixip/queuemetrics.outbox` by convention) and raises the
      alarm once per saturation episode; the file is an **internal kelixip
      buffer** (reprise après redémarrage), not an integration intermediary:
      only this module reads it and empties it towards QueueMetrics;
    * without — drops the entry **and raises the alarm loudly** (the design's
      "plutôt que perte silencieuse" taken literally: a drop is always logged).

  Honest limit, written down because it matters: entries still in **memory**
  at a crash are lost — the design chose a memory outbox with spill at
  saturation, not a write-ahead log. The spill file carries only the overflow,
  and it is replayed at start (entries reload in order, `seq` preserved).

  ## State

      %{buffer_max, spill_file, queue, size, next_seq, hwm, spilled, dropped, alarmed?}

  `hwm` is the last acked `seq` — the high-water mark the reprise resumes
  from. `spilled` counts the entries currently in the file, `dropped` the
  entries dropped for want of a spill file.
  """

  use GenServer
  require Logger

  @name __MODULE__

  # ── API ──────────────────────────────────────────────────────────────────────

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: @name)
  end

  @doc "Buffer one formatted line. Never blocks the caller (a cast)."
  @spec push(String.t()) :: :ok
  def push(line) when is_binary(line), do: GenServer.cast(@name, {:push, line})

  @doc "The head entry `{seq, line}`, or `:empty`. Reloads a spill chunk when memory runs dry."
  @spec peek() :: {:ok, {non_neg_integer, String.t()}} | :empty
  def peek, do: GenServer.call(@name, :peek)

  @doc "Remove the head entry once the sink accepted it; advances the high-water mark."
  @spec ack(non_neg_integer) :: :ok
  def ack(seq) when is_integer(seq), do: GenServer.call(@name, {:ack, seq})

  @doc "The outbox state for `kelictl queuemetrics status`."
  @spec status() :: map()
  def status, do: GenServer.call(@name, :status)

  # ── GenServer ───────────────────────────────────────────────────────────────

  @impl GenServer
  def init(opts) do
    buffer_max = Keyword.get(opts, :buffer_max, 10_000)
    spill_file = Keyword.get(opts, :spill_file)

    state = %{
      buffer_max: buffer_max,
      spill_file: spill_file,
      queue: :queue.new(),
      size: 0,
      next_seq: 0,
      hwm: -1,
      spilled: 0,
      dropped: 0,
      alarmed?: false
    }

    {:ok, reload(state)}
  end

  @impl GenServer
  def handle_cast({:push, line}, state) do
    {:noreply, do_push(state, line)}
  end

  @impl GenServer
  def handle_call(:peek, _from, state) do
    state = load_spill_chunk(state)

    case :queue.peek(state.queue) do
      {:value, entry} -> {:reply, {:ok, entry}, state}
      :empty -> {:reply, :empty, state}
    end
  end

  def handle_call({:ack, seq}, _from, state) do
    case :queue.peek(state.queue) do
      {:value, {^seq, _line}} ->
        {_entry, queue} = :queue.out(state.queue)
        {:reply, :ok, %{state | queue: queue, size: state.size - 1, hwm: seq, alarmed?: false}}

      _ ->
        # an ack of something that is not the head is a bug in the exporter,
        # not a reason to corrupt the order — ignore it loudly
        Logger.warning(module: __MODULE__, message: "ack of seq #{seq} is not the head; ignored")
        {:reply, :ok, state}
    end
  end

  def handle_call(:status, _from, state) do
    {:reply,
     %{
       depth: state.size,
       buffer_max: state.buffer_max,
       hwm: state.hwm,
       next_seq: state.next_seq,
       spilled: state.spilled,
       dropped: state.dropped,
       spill_file: state.spill_file,
       alarm: state.alarmed?
     }, state}
  end

  # ── push ────────────────────────────────────────────────────────────────────

  defp do_push(state, line) do
    seq = state.next_seq

    if state.size < state.buffer_max do
      enqueue(%{state | next_seq: seq + 1}, {seq, line})
    else
      saturate(%{state | next_seq: seq + 1}, {seq, line})
    end
  end

  defp enqueue(state, entry) do
    %{state | queue: :queue.in(entry, state.queue), size: state.size + 1}
  end

  # The outbox is full: spill to the file when one is configured, drop loudly
  # otherwise. The alarm is raised once per saturation episode — `alarmed?`
  # clears when an ack makes room again — so a long outage logs once, not per
  # entry.
  defp saturate(state, {seq, line}) do
    case state.spill_file do
      nil ->
        state = alarm(state, "outbox full (#{state.buffer_max}) and no spill_file: entry #{seq} DROPPED")
        %{state | dropped: state.dropped + 1}

      path ->
        case File.open(path, [:append, :utf8]) do
          {:ok, io} ->
            IO.puts(io, "#{seq}\t#{line}")
            File.close(io)
            state = alarm(state, "outbox full (#{state.buffer_max}): entry #{seq} spilled to #{path}")
            %{state | spilled: state.spilled + 1}

          {:error, reason} ->
            state =
              alarm(
                state,
                "outbox full and spill to #{path} failed (#{:file.format_error(reason)}): entry #{seq} DROPPED"
              )

            %{state | dropped: state.dropped + 1}
        end
    end
  end

  defp alarm(%{alarmed?: true} = state, _message), do: state

  defp alarm(state, message) do
    Logger.error(module: __MODULE__, message: "queuemetrics outbox alarm: #{message}")
    %{state | alarmed?: true}
  end

  # ── the spill file ──────────────────────────────────────────────────────────

  # At start: replay the file — the overflow of a previous life — into memory
  # (up to buffer_max), the remainder stays in the file. Entries keep their
  # seq; next_seq continues after the highest seen.
  defp reload(%{spill_file: nil} = state), do: state

  defp reload(state) do
    case read_spill(state.spill_file) do
      [] ->
        state

      entries ->
        Logger.warning(
          module: __MODULE__,
          message:
            "queuemetrics outbox: replaying #{length(entries)} spilled entries from #{state.spill_file}"
        )

        {memory, rest} = Enum.split(entries, state.buffer_max)
        state = Enum.reduce(memory, state, &enqueue(&2, &1))
        state = %{state | next_seq: next_after(entries), hwm: hwm_before(memory)}
        write_spill(state.spill_file, rest)
        %{state | spilled: length(rest)}
    end
  end

  # Memory ran dry and the file still holds overflow: load the next chunk so
  # the exporter never sees :empty while entries wait on disk.
  defp load_spill_chunk(%{size: 0, spilled: spilled} = state) when spilled > 0 do
    case read_spill(state.spill_file) do
      [] ->
        %{state | spilled: 0}

      entries ->
        {memory, rest} = Enum.split(entries, state.buffer_max)
        state = Enum.reduce(memory, state, &enqueue(&2, &1))
        write_spill(state.spill_file, rest)
        %{state | spilled: length(rest), next_seq: max(state.next_seq, next_after(entries))}
    end
  end

  defp load_spill_chunk(state), do: state

  defp read_spill(nil), do: []

  defp read_spill(path) do
    case File.read(path) do
      {:ok, content} ->
        content
        |> String.split("\n", trim: true)
        |> Enum.flat_map(fn row ->
          case String.split(row, "\t", parts: 2) do
            [seq, line] ->
              case Integer.parse(seq) do
                {n, ""} -> [{n, line}]
                _ -> []
              end

            _ ->
              []
          end
        end)

      {:error, _} ->
        []
    end
  end

  defp write_spill(nil, _entries), do: :ok

  defp write_spill(path, entries) do
    content = Enum.map_join(entries, "", fn {seq, line} -> "#{seq}\t#{line}\n" end)

    case File.write(path, content) do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message: "queuemetrics outbox: cannot rewrite #{path} (#{:file.format_error(reason)})"
        )

        :ok
    end
  end

  defp next_after([]), do: 0
  defp next_after(entries), do: entries |> Enum.map(&elem(&1, 0)) |> Enum.max() |> Kernel.+(1)

  # The high-water mark a replay resumes from: just before the oldest reloaded
  # entry. The entries that were in memory at the crash are gone (the design's
  # memory outbox); the mark is approximate across a restart, exact within one.
  defp hwm_before([]), do: -1
  defp hwm_before(entries), do: entries |> Enum.map(&elem(&1, 0)) |> Enum.min() |> Kernel.-(1)
end
