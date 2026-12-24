# Release 1.10.3

2026-12-24 — since 1.10.2 (2026-12-19). Theme: operating the ACD — an
optional QueueMetrics export, media relay with WebRTC fallback, and more
accurate queue state.

## QueueMetrics export (new optional package)

The new `kelixip-mod-queuemetrics` subpackage exports the ACD to
[QueueMetrics (Loway)](../kelixip/modules/queuemetrics.md). It consumes the
queue module's call and agent events, formats eight-field `queue_log` lines and
pushes them in order over HTTP to `jsonQLoaderApi.do` — no Uniloader,
intermediate database or shared file.

- Calls export `ENTERQUEUE`, `RINGNOANSWER`, `CONNECT`, `COMPLETEAGENT` and
  `ABANDON`; agents export login/logout, pause/unpause and wrap-up transitions.
- A bounded outbox, high-water mark, ordered at-least-once delivery,
  exponential backoff and alarms isolate QueueMetrics outages from call
  distribution. `spill_file` enables disk overflow and replay; without it,
  saturation drops entries **with an alarm and a counter**, never silently.
- `config_sync = true` optionally mirrors queues and agents through
  `jsonEditorApi.do`. The v1 mirror creates and updates, but never deletes.
- `kelictl queuemetrics status` and `GET /modules/queuemetrics/status` expose
  the outbox, delivery, error and alarm state.

The package requires `kelixip-mod-queue` at the same version. A minimal
configuration is:

```toml
[module.queue]

[module.queuemetrics]
url        = "https://qm.example.com/queuemetrics"
user       = "robot"
password   = "secret"
spill_file = "/var/lib/kelixip/queuemetrics.outbox"
```

**Integration status:** this is the v1 implementation, not a claim that every
QueueMetrics deployment is already validated. The exact ingestion contract of
the target version (URL, authentication, accepted line format and realtime
latency) remains Q0, to confirm with Loway. Real-server report and realtime
acceptance (Q5/Q6) also remains to be performed. The contract is isolated in
the sink so that validation can change it without changing queue distribution.

## Media relay and WebRTC offer ladder

`Queue.SBB.queue/1` now accepts `media:` and `profile:` options:

- `media: {:mediaserver, …}` terminates both legs on a media server. The block
  connects the plane when the host has not already done so, answers 503 when
  no plane is available, and releases what it connected on every exit that does
  not hand a live call to the host.
- `profile: :webrtc_if_supported` presumes WebRTC on the agent and walks down
  on a 488 through AVPF to plain SIP/AVP, without exposing those refusals to
  the caller. A member's `webrtc` flag is applied per attempt: `false` selects
  plain RTP/AVP immediately, while the default `true` preserves the ladder.
  The flag is inert without an offer profile.
- The framework also clamps a provider target's offer ladder from its own
  `webrtc:` attempt option, including the first target.

`queue-with-auth.exs` now enables both options and uses a media-aware bridge
with resource cleanup. It currently configures audio on both legs, accepts
WebRTC on the inbound leg when offered, and avoids transcoding. **It therefore
requires a reachable media server**; without one, the call is refused with 503.
Other users of `Queue.SBB.queue()` remain signalling-only by default, and
`profile:` without `media:` is refused.

See the [queue module documentation](../kelixip/modules/queue.md) for the
configuration and ownership rules.

## Queue SBB caller-departure contract (breaking change)

The three queue returns for a caller leaving while waiting are now one return
with an explicit cause:

| Before | Now |
|---|---|
| `{:queue, :cancelled, %{code: code}}` | `{:queue, :caller_left, %{cause: :cancelled, code: code}}` |
| `{:queue, :caller_hung_up, %{}}` | `{:queue, :caller_left, %{cause: :hung_up}}` |
| `{:queue, :caller_gone, %{reason: reason}}` | `{:queue, :caller_left, %{cause: :gone, reason: reason}}` |

`code` and `reason` retain their previous meanings. Custom scripts matching the
old tuples must migrate; `acd.exs` and `queue-with-auth.exs` are updated. This
change is limited to the `:queue` namespace — `:call`, `:auth` and `:bridge`
events are unchanged.

## Queue correctness and live state

- A `603 Decline` from an agent now tries the next agent instead of cutting the
  call (`retry_on` includes 603; 487 remains excluded).
- A ring-out clears the attempt's AOR occupancy stamp. The agent becomes
  available again and the call can return after `retry`, rather than remaining
  stuck as `ringing` until `max_wait`.
- `subscribe_queues/2` live rows now include active calls with `caller`,
  `agent`, `wait` and `talk`. Answered calls move from `waiting` to `active`
  and leave the list when they end.
- Queue presence follows its agents: `open` while one can take a call, `open`
  with RPID `busy` while none can but at least one is logged in, and `closed`
  when none is logged in. Invalid members do not count, and deleting a queue
  withdraws its presence report.

## Documentation

The `auth_db` documentation now lists the PostgreSQL privileges required by
the module, including the separate sequence grant needed by `user create`
(`USAGE` on `subscriber_id_seq`).

## Upgrading

1. Upgrade kelixip and the installed modules together. Install
   `kelixip-mod-queuemetrics` only if the QueueMetrics export is wanted.
2. Migrate custom queue scripts from the three old caller-departure tuples to
   `:caller_left` using the table above.
3. For `queue-with-auth.exs`, configure a reachable media server and review
   each member's `webrtc` flag. For QueueMetrics, confirm the target's ingestion
   contract with Loway before enabling `[module.queuemetrics]`; configure
   `spill_file` and optional `config_sync` as needed.
4. `systemctl restart kelixip`.
