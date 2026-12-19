defmodule Kelix.Mod.Queuemetrics.Exporter do
  @moduledoc """
  The exporter of `docs/design/acd-queuemetric.md` (lot Q1): the one process
  that drains the outbox and pushes the lines to QueueMetrics through the
  configured `Kelix.Mod.Queuemetrics.Sink`.

  **One writer, in order, at-least-once** (decisions 2 and 3): the exporter
  peeks the head entry, pushes it, and acks it only when the sink accepted it.
  A refusal or a network error retries the SAME line — never the next one —
  with an exponential backoff capped at `retry_max_ms`, so an outage costs
  latency, not order and not loss. After `alarm_after` consecutive failures
  the alarm is raised (Logger.error + the `alarm` field of `status/0`) and
  stays raised until a send succeeds again.

  While the outbox is empty the exporter polls on `:idle_ms` — the design's
  realtime target is a latency under 2 s, and 200 ms of poll plus one HTTP
  round-trip fits it comfortably. After each accepted line the next drain is
  immediate, so a burst flows at the sink's own pace.

  The exporter is deliberately the only process that ever calls the sink: a
  slow or wedged QueueMetrics stalls this process and nothing else.
  """

  use GenServer
  require Logger

  alias Kelix.Mod.Queuemetrics.Outbox

  @name __MODULE__
  @default_idle_ms 200

  # ── API ──────────────────────────────────────────────────────────────────────

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: @name)
  end

  @doc "The exporter state for `kelictl queuemetrics status`."
  @spec status() :: map()
  def status, do: GenServer.call(@name, :status)

  # ── GenServer ───────────────────────────────────────────────────────────────

  @impl GenServer
  def init(opts) do
    sink = Keyword.fetch!(opts, :sink)
    config = Keyword.get(opts, :config, %{})

    case sink.init(config) do
      {:ok, sink_state} ->
        state = %{
          sink: sink,
          sink_state: sink_state,
          retry_ms: Keyword.get(opts, :retry_ms, 1_000),
          retry_max_ms: Keyword.get(opts, :retry_max_ms, 30_000),
          alarm_after: Keyword.get(opts, :alarm_after, 5),
          idle_ms: Keyword.get(opts, :idle_ms, @default_idle_ms),
          failures: 0,
          alarm?: false,
          last_send: nil,
          last_error: nil,
          timer: nil
        }

        {:ok, schedule(state, 0)}

      {:error, reason} ->
        Logger.error(module: __MODULE__, message: "queuemetrics sink refused its config: #{inspect(reason)}")
        {:stop, reason}
    end
  end

  @impl GenServer
  def handle_info(:drain, state) do
    {:noreply, drain(%{state | timer: nil})}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl GenServer
  def handle_call(:status, _from, state) do
    {:reply,
     %{
       sink: inspect(state.sink),
       failures: state.failures,
       alarm: state.alarm?,
       last_send: state.last_send,
       last_error: state.last_error
     }, state}
  end

  # ── the drain loop ──────────────────────────────────────────────────────────

  defp drain(state) do
    case Outbox.peek() do
      {:ok, {seq, line}} ->
        case state.sink.push(line, state.sink_state) do
          {:ok, sink_state} ->
            :ok = Outbox.ack(seq)

            state = %{
              state
              | sink_state: sink_state,
                failures: 0,
                last_send: %{at: DateTime.utc_now() |> DateTime.to_iso8601(), seq: seq},
                last_error: nil
            }

            state = recovered(state)
            schedule(state, 0)

          {:error, reason, sink_state} ->
            failures = state.failures + 1

            state = %{
              state
              | sink_state: sink_state,
                failures: failures,
                last_error: %{
                  at: DateTime.utc_now() |> DateTime.to_iso8601(),
                  seq: seq,
                  reason: inspect(reason)
                }
            }

            state = maybe_alarm(state)
            # exponential backoff, capped: retry_ms * 2^(failures-1)
            backoff = min(state.retry_ms * Integer.pow(2, failures - 1), state.retry_max_ms)
            schedule(state, backoff)
        end

      :empty ->
        schedule(state, state.idle_ms)
    end
  end

  defp maybe_alarm(%{alarm?: true} = state), do: state

  defp maybe_alarm(state) do
    if state.failures >= state.alarm_after do
      Logger.error(
        module: __MODULE__,
        message:
          "queuemetrics export alarm: #{state.failures} consecutive failures, last: " <>
            "#{state.last_error.reason} (seq #{state.last_error.seq}) — lines are kept in the outbox"
      )

      %{state | alarm?: true}
    else
      state
    end
  end

  defp recovered(%{alarm?: true} = state) do
    Logger.warning(module: __MODULE__, message: "queuemetrics export recovered: the sink accepts again")
    %{state | alarm?: false}
  end

  defp recovered(state), do: state

  defp schedule(state, ms) do
    if state.timer, do: Process.cancel_timer(state.timer)
    %{state | timer: Process.send_after(self(), :drain, ms)}
  end
end
