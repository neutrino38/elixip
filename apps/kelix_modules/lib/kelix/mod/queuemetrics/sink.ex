defmodule Kelix.Mod.Queuemetrics.Sink do
  @moduledoc """
  The transport behaviour of the QueueMetrics adapter (lot Q1 of
  `docs/design/acd-queuemetric.md`): everything the exporter needs from the
  component that turns a `queue_log` line into bits on the wire.

  The design isolates the ingestion contract in this behaviour on purpose:
  point ouvert 1 (bloquant) is the exact contract of the deployed QueueMetrics
  — URL, auth, accepted line format, realtime latency — to be confirmed with
  Loway. When Q0 answers, **only the implementation of this behaviour
  changes**; the outbox, the exporter, the module and the queue events do not.

  A sink is a plain module, not a process: the exporter calls it in its own
  process, so a slow sink slows the export and never the distribution.

    * `init/1` — validate the module config and return the sink's state
      (credentials, endpoints, an `:httpc` profile…). Called once at start.
    * `push/2` — send ONE line, synchronously, and answer `{:ok, new_state}`
      when QueueMetrics accepted it, `{:error, reason, new_state}` otherwise.
      The exporter retries the same line until it is accepted (at-least-once).

  The reference implementation is `Kelix.Mod.Queuemetrics.Sink.HttpPush` —
  direct HTTP push to `jsonQLoaderApi.do`, no Uniloader, no intermediate
  base, no shared file (the constraint posed by the design). Tests substitute
  a recording sink.
  """

  @doc "Validate the config and return the sink state."
  @callback init(config :: map()) :: {:ok, term()} | {:error, term()}

  @doc "Push one queue_log line; {:ok, state} when accepted, {:error, reason, state} otherwise."
  @callback push(line :: String.t(), state :: term()) ::
              {:ok, term()} | {:error, term(), term()}
end
