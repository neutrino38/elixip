defmodule Kelix.Mod.Queuemetrics.QueueLog do
  @moduledoc """
  The `queue_log` line contract of `docs/design/acd-queuemetric.md` — the pivot
  format QueueMetrics ingests for its reports AND its realtime (decision 2).
  Pure functions: internal events in, lines out, no process, no I/O — which is
  what makes the exact-line test of lot Q1 possible without a QueueMetrics.

  A line is the Asterisk `queue_log` shape, fields separated by `|`, always
  eight fields (trailing empties kept, so a parser never guesses):

      epoch|callid|queue|agent|VERB|data1|data2|data3

  `epoch` is UTC seconds. The identity rules are the design's: the call is its
  Call-ID, the queue is `slug@domain` **mapped** through `queue_map`, the agent
  is the user part of its AOR — the **full AOR for an external agent**
  (acd-proxy-exterieur.md), so the reports tell local agents from agents
  behind a proxy — **mapped** through `agent_map` when the administration
  conventionned another name (point ouvert 3).

  ## The correspondence (design, « Correspondance des événements »)

  | internal event | line | data fields |
  |---|---|---|
  | `{:enter, …}` | `ENTERQUEUE` | data2 = caller |
  | `{:offer, …}` | *none* | the offer is materialised by its outcome |
  | `{:ring_no_answer, …}` | `RINGNOANSWER` | data1 = ring seconds |
  | `{:ring_rejected, …}` | `RINGNOANSWER` | data1 = ring s, data2 = code |
  | `{:connected, …}` | `CONNECT` | data1 = wait s, data3 = ring s |
  | `{:completed, by: :agent, …}` | `COMPLETEAGENT` | data1 = wait s, data2 = talk s |
  | `{:completed, by: :caller, …}` | `COMPLETECALLER` | idem |
  | `{:abandoned, …}` | `ABANDON` | data1 = position, data2 = wait s |
  | login / logout (edge) | `AGENTLOGIN` / `AGENTLOGOFF` | per member queue |
  | pause / unpause | `PAUSE` / `UNPAUSE` | data1 = code |
  | wrap-up start / stop | `WRAPUPSTART` / `WRAPUPSTOP` | not standard Asterisk |

  The offer emits no line of its own: `queue_log` has no RINGSTART, and
  QueueMetrics reads the attempt from its outcome (`RINGNOANSWER` /
  `CONNECT`). The event is still emitted (the design lists the offer among the
  emission points) so a sink that wants it can use it.

  ## What is deliberately not here

  The exact ingestion contract of the deployed QueueMetrics — URL, auth,
  accepted line format — is point ouvert 1 (bloquant, à valider avec Loway).
  This module is the format; the transport is `Kelix.Mod.Queuemetrics.Sink`.
  If Q0 comes back with another line shape, only this module changes.
  """

  @typedoc """
  The mapping tables of the `[module.queuemetrics]` block, as one map:
  `%{queue_map: %{}, agent_map: %{}, pause_codes: %{}}`. All three are
  overrides: absent an entry, the identity rule above applies.
  """
  @type mapping :: %{queue_map: %{String.t() => String.t()}, agent_map: %{String.t() => String.t()}, pause_codes: %{String.t() => String.t()}}

  @doc "The QueueMetrics queue name of the kelixip queue `{domain, slug}`."
  @spec queue_name({String.t(), String.t()}, mapping) :: String.t()
  def queue_name({domain, slug}, mapping) do
    token = "#{slug}@#{domain}"
    Map.get(mapping.queue_map, token, token)
  end

  @doc """
  The QueueMetrics agent name of an AOR: the `agent_map` override, else the
  full AOR for an external agent (behind a proxy), else its user part.
  """
  @spec agent_name(String.t(), boolean, mapping) :: String.t()
  def agent_name(aor, external?, mapping) do
    case Map.get(mapping.agent_map, aor) do
      nil -> if external?, do: aor, else: aor |> String.split("@") |> hd()
      name -> name
    end
  end

  @doc "The QueueMetrics pause code of a kelixip pause reason."
  @spec pause_code(String.t(), mapping) :: String.t()
  def pause_code(reason, mapping), do: Map.get(mapping.pause_codes, reason, reason)

  @doc """
  The lines of one call event of the queue `key = {domain, slug}`.
  `external?` tells whether the event's agent is an external member (the
  module reads it from the agents table where the state lives).
  """
  @spec call_lines({String.t(), String.t()}, tuple(), mapping, boolean) :: [String.t()]
  def call_lines(key, event, mapping, external? \\ false)

  def call_lines(key, {:enter, %{callid: callid, caller: caller, at: at}}, mapping, _external?) do
    [line(at, callid, queue_name(key, mapping), "", "ENTERQUEUE", ["", caller || ""])]
  end

  # the offer materialises through its outcome — no line of its own
  def call_lines(_key, {:offer, _offer}, _mapping, _external?), do: []

  def call_lines(key, {:ring_no_answer, %{callid: callid, agent: agent, at: at, ring_s: ring_s}}, mapping, external?) do
    [line(at, callid, queue_name(key, mapping), agent_name(agent, external?, mapping), "RINGNOANSWER", [Integer.to_string(ring_s)])]
  end

  def call_lines(key, {:ring_rejected, %{callid: callid, agent: agent, at: at, code: code, ring_s: ring_s}}, mapping, external?) do
    [
      line(at, callid, queue_name(key, mapping), agent_name(agent, external?, mapping), "RINGNOANSWER", [
        Integer.to_string(ring_s),
        Integer.to_string(code)
      ])
    ]
  end

  def call_lines(key, {:connected, %{callid: callid, agent: agent, at: at, wait_s: wait_s, ring_s: ring_s}}, mapping, external?) do
    [
      line(at, callid, queue_name(key, mapping), agent_name(agent, external?, mapping), "CONNECT", [
        Integer.to_string(wait_s),
        "",
        Integer.to_string(ring_s)
      ])
    ]
  end

  def call_lines(key, {:completed, %{callid: callid, agent: agent, at: at, wait_s: wait_s, talk_s: talk_s, by: by}}, mapping, external?) do
    verb = if by == :caller, do: "COMPLETECALLER", else: "COMPLETEAGENT"

    [
      line(at, callid, queue_name(key, mapping), agent_name(agent, external?, mapping), verb, [
        Integer.to_string(wait_s),
        Integer.to_string(talk_s)
      ])
    ]
  end

  def call_lines(key, {:abandoned, %{callid: callid, agent: agent, at: at, wait_s: wait_s, position: position}}, mapping, external?) do
    agent_name = if is_binary(agent), do: agent_name(agent, external?, mapping), else: ""

    [
      line(at, callid, queue_name(key, mapping), agent_name, "ABANDON", [
        if(is_integer(position), do: Integer.to_string(position), else: ""),
        Integer.to_string(wait_s)
      ])
    ]
  end

  @doc """
  The lines of one agent event. `{:autopause, …}` / `{:unautopause, …}` are
  the queue's own pause flag (invisible in the agents table, so emitted
  explicitly by the queue service); `{:state_changed, …}` carries no line of
  its own — the module reads the agents table and edge-detects login, pause
  and wrap-up transitions (lot Q3).
  """
  @spec agent_lines(tuple(), mapping, boolean) :: [String.t()]
  def agent_lines(event, mapping, external? \\ false)

  def agent_lines({:autopause, %{key: key, aor: aor, at: at}}, mapping, external?) do
    [
      line(at, "", queue_name(key, mapping), agent_name(aor, external?, mapping), "PAUSE", [
        pause_code("autopause", mapping)
      ])
    ]
  end

  def agent_lines({:unautopause, %{key: key, aor: aor, at: at}}, mapping, external?) do
    [
      line(at, "", queue_name(key, mapping), agent_name(aor, external?, mapping), "UNPAUSE", [
        pause_code("autopause", mapping)
      ])
    ]
  end

  def agent_lines({:state_changed, _change}, _mapping, _external?), do: []

  @doc """
  The login / logout / pause / wrap-up lines of an agent state transition,
  edge-detected by the module from the agents table row. One line per queue
  the AOR is a member of — `queue_log` associates an agent with a queue, and
  a kelixip login is global: the agent becomes available to all its queues.
  """
  @spec transition_lines(atom(), String.t(), [{String.t(), String.t()}], pos_integer(), mapping, boolean) :: [String.t()]
  def transition_lines(kind, aor, member_queues, at, mapping, external?) do
    agent = agent_name(aor, external?, mapping)

    for {domain, slug} <- member_queues do
      queue = queue_name({domain, slug}, mapping)

      case kind do
        :login -> line(at, "", queue, agent, "AGENTLOGIN", [])
        :logout -> line(at, "", queue, agent, "AGENTLOGOFF", [])
        {:pause, code} -> line(at, "", queue, agent, "PAUSE", [pause_code(code, mapping)])
        :unpause -> line(at, "", queue, agent, "UNPAUSE", [])
        :wrapup_start -> line(at, "", queue, agent, "WRAPUPSTART", [])
        :wrapup_stop -> line(at, "", queue, agent, "WRAPUPSTOP", [])
      end
    end
  end

  # The one line shape: eight fields, pipe-separated, epoch seconds first.
  defp line(at, callid, queue, agent, verb, data) do
    fields = [Integer.to_string(at), callid || "", queue, agent, verb | data]
    fields = fields ++ List.duplicate("", 8 - length(fields))
    Enum.join(Enum.take(fields, 8), "|")
  end
end
