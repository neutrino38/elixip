# queuemetrics

Exports the ACD of kelixip to **QueueMetrics** (Loway): the **calls** (for the
reports), the **agents** (states, logins, pauses) and the **realtime**
(waiting calls, agents, calls in progress), by pushing `queue_log` lines
directly over HTTP to `jsonQLoaderApi.do`. Design:
[`docs/design/acd-queuemetric.md`](../../../design/acd-queuemetric.md).

kelixip does not modify its distribution for QueueMetrics: the `queue` module
emits internal events, this module transforms them into `queue_log` lines,
buffers them in a bounded outbox and one exporter process pushes them. The
export never slows nor blocks the distribution, and a QueueMetrics outage
costs latency, not calls.

## Loading

The block lives in `config.toml`, next to `[module.queue]` — the module
refuses to start without the `queue` module. No script imports it: it has no
facade, it only consumes the queue module's events.

```toml
# config.toml
[module.queuemetrics]
url      = "https://qm.example.com/queuemetrics"
user     = "robot"
password = "secret"
```

## Parameters

| Key | Type | Default | Description |
|---|---|---|---|
| `url` | string | **required** | Base URL of QueueMetrics, e.g. `https://qm.example.com/queuemetrics`. The sink appends `/jsonQLoaderApi.do` (events) and `/jsonEditorApi.do` (config mirror) |
| `user` | string | **required** | HTTP basic auth user (the QueueMetrics « robot » user) |
| `password` | string | **required** | HTTP basic auth password — never logged, same discipline as the `auth_ha1` |
| `token` | string | none | Partition token, sent as a query parameter |
| `buffer_max` | integer | `10000` | Bound of the in-memory outbox |
| `retry_ms` | integer | `1000` | First retry backoff after a failed push (ms) |
| `retry_max_ms` | integer | `30000` | Cap of the exponential backoff (ms) |
| `alarm_after` | integer | `5` | Consecutive failures before the export alarm |
| `idle_ms` | integer | `200` | Poll of the outbox while it is empty (ms) — bounds the realtime latency |
| `timeout_ms` | integer | `10000` | HTTP timeout of one push (ms) |
| `spill_file` | string | none | Overflow file (e.g. `/var/lib/kelixip/queuemetrics.outbox`). Without it, a full outbox **drops loudly** (alarm + counter) rather than silently |
| `queue_map` | table | `{}` | Overrides: `"slug@domain" = "queuemetrics-queue"` |
| `agent_map` | table | `{}` | Overrides: `"user@domain" = "Agent/101"` |
| `pause_codes` | table | `{}` | Overrides: `"autopause" = "11"` — the QueueMetrics pause codes are protected by keys (point ouvert 2 of the design) |
| `config_sync` | boolean | `false` | Mirror the queues and agents to QueueMetrics (`jsonEditorApi.do`, lot Q4) |
| `sync_mapped_only` | boolean | `false` | With `config_sync`: only push what the mapping tables declare; an unmapped entity alarms and is skipped — never created wild |
| `sync_interval_ms` | integer | `60000` | Period of the config mirror (ms) |
| `sink` | string | `Elixir.Kelix.Mod.Queuemetrics.Sink.HttpPush` | The transport module (a `Kelix.Mod.Queuemetrics.Sink`) |

## The contract — pending Q0

The exact ingestion contract of the deployed QueueMetrics (URL, auth,
accepted line format, realtime latency) is **point ouvert 1 of the design,
bloquant**, to confirm with Loway on the deployed version. What is
implemented is the Uniloader-style contract the design documents, and every
choice of it sits in the sink (`Kelix.Mod.Queuemetrics.Sink.HttpPush` for the
events, `Kelix.Mod.Queuemetrics.Sink.ConfigApi` for the config mirror), so
the Q0 answer changes nothing else:

- `POST {url}/jsonQLoaderApi.do?token=…`, HTTP basic auth, body = one
  `queue_log` line + `\n` (`text/plain`), one line per request, each send
  waiting for the previous one's answer; any 2xx is accepted, anything else
  is retried (at-least-once — QueueMetrics dedups on its own high-water
  mark);
- a line is eight fields, `|` separated:
  `epoch|callid|queue|agent|VERB|data1|data2|data3` (UTC epoch seconds).

## Identity

- **call** = its Call-ID;
- **queue** = `slug@domain`, overridden by `queue_map`;
- **agent** = the user part of the AOR — the **full AOR for an external
  agent** (behind a proxy, `acd-proxy-exterieur.md`), so the reports tell
  local agents from proxied ones — overridden by `agent_map`.

## The events exported

| kelixip | `queue_log` | QueueMetrics |
|---|---|---|
| call enters a queue | `ENTERQUEUE` (data2 = caller) | waiting call |
| agent offered | *no line* — materialised by its outcome | attempt |
| ring-out / refusal | `RINGNOANSWER` (data1 = ring s, data2 = code) | failed attempt |
| answer | `CONNECT` (data1 = wait s, data3 = ring s) | answered call, wait time |
| call ends | `COMPLETEAGENT` (data1 = wait s, data2 = talk s) | talk time |
| caller gives up / max_wait / tear-down | `ABANDON` (data2 = wait s) | lost call |
| login / logout | `AGENTLOGIN` / `AGENTLOGOFF`, once per member queue | agent connected |
| pause / unpause (RPID or autopause) | `PAUSE` / `UNPAUSE` (data1 = code) | agent paused |
| wrap-up | `WRAPUPSTART` / `WRAPUPSTOP` (not standard Asterisk) | planned unavailability |

Known limits of v1, written down: who hung up first is not known at the
queue server — `COMPLETEAGENT` is always emitted (never `COMPLETECALLER`);
an agent both RPID-paused and autopaused can produce overlapping
`PAUSE`/`UNPAUSE` lines; the config mirror creates and updates but never
deletes on QueueMetrics.

## Control commands

`kelictl queuemetrics status` / `GET /modules/queuemetrics/status` — the
outbox depth and high-water mark, the spilled/dropped counts, the
exporter's last send and last error, the alarm flags, the tracked agents.

## Events

**none** — the module consumes the queue module's events
(`Queue.subscribe_call_events/1`, `Queue.subscribe_agent_events/1`) and
sends nothing to subscribers.

## Examples

```toml
# config.toml
[module.queue]
queue_file = "/var/lib/kelixip/queues.json"

[module.queuemetrics]
url        = "https://qm.example.com/queuemetrics"
user       = "robot"
password   = "secret"
token      = "partition1"
spill_file = "/var/lib/kelixip/queuemetrics.outbox"
queue_map  = { "support@acd.example.com" = "support" }
agent_map  = { "alice@example.com" = "Agent/101" }
pause_codes = { "autopause" = "11" }
config_sync = true
```

```console
$ kelictl queuemetrics status
depth: 0
buffer_max: 10000
hwm: 42
spilled: 0
dropped: 0
alarm: false
failures: 0
last_send: …
agents_tracked: 3
subscribed: true
```

## Exploitation

- **Saturation**: with `spill_file`, a full outbox overflows to the file
  (replayed at restart) and alarms once per episode; without it, entries are
  dropped **with** an alarm and a counter — never silently. Entries still in
  memory at a crash are lost (the design chose a memory outbox, not a
  write-ahead log).
- **Alarm**: after `alarm_after` consecutive push failures the exporter
  logs an error and `status` shows `alarm: true`; the lines stay in the
  outbox and flow again when QueueMetrics recovers.
- **One writer**: in cluster, only the node that owns the queue exports its
  calls (design decision 3) — no duplicates in the reports.
