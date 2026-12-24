# queue

Call queues (ACD, automatic call distribution): a caller dials a **queue** — a
named object of a dedicated ACD domain — waits, and is connected to the next
available agent, chosen by the queue's distribution policy. The model is
asterisk's `app_queue`; the design is
[docs/design/DESIGN-ACD.md](../../design/DESIGN-ACD.md).

The queue never holds a call leg itself: it answers questions, the scenario
acts. A script hands a call to a queue with `peer/2` and walks the hunt the
queue drives (`provider`, `fork: :serial`).

## Loading

```toml
# config.toml
[module.registrar]
[module.presence]
[module.dialog_state]

[module.queue]
```

The module reads the registrar (where an agent is reached), the presence
collection (an agent's own pause) and the dialog feed (is the agent already on
a call): `validate_config/1` refuses the block when any of the three modules is
not loaded. The ACD domain is a domain of its own, next to the domain of the
users (`acd.example.com` next to `example.com`).

The queue states its own presence on the module's authority
(`Kelix.Mod.Presence.report/4`, source `:queue`), driven by its agents:
`open` while one member can take a call, `open` + RPID `busy` while none can
but at least one is still logged in (pause, wrap-up, ringing included),
`closed` when no member is logged in at all — reported only when the state
changes, and withdrawn when the queue is deleted. A watcher of
`sip:<slug>@<acd-domain>` gets that document (design §5 of
`docs/design/DESIGN-ACD.md`).

Scripts that drive a queue declare it, so they are refused at load time when
the module is missing instead of failing on the first call:

```elixir
config(uses_modules: [:queue])
```

## Parameters

| Key | Type | Default | Description |
|---|---|---|---|
| `queue_file` | path | — (in memory) | Where the queues and their members are kept. Absent: the queues live in memory and a restart forgets them, which the module says at start |
| `poll_ms` | positive integer | `1000` | How often a waiting call is re-examined, in milliseconds |

## Facades

```elixir
import Kelix.Mod.Queue
```

### `peer/2,3`

```elixir
peer(sip_ctx, slug, opts \\ []) :: {:ok, %SIP.B2bua.Peer{}} | {:error, :unknown_queue | :empty | :down | :timeout}
```

The peer to forward a call to, to hunt in the queue `slug` of the context's
(ACD) domain. The peer carries `provider: {Kelix.Mod.Queue, {domain, slug}}`,
`fork: :serial`, `notify_progress: true` and `retry_on: [400..599, 603]`.
`{:error, :unknown_queue}` when no such queue exists, `{:error, :empty}` when
no agent is logged in.

`retry_on` widens the framework's default (`400..599`) with `603 Decline`: the
default stops a hunt on a 6xx (a "global" refusal, RFC 3261 §16.7 — right for
one user's phones), but a queue's targets are different agents, and a handset
that presses Decline sends a 603. Without it the 603 is relayed to the caller
and the call is cut; with it the refusal is reported `{:rejected, uri, 603}`
and the agent joins the call's `tried` round, as for a 486, so the next agent
rings.

`opts` may carry `profile:` — an offer profile of `SIP.B2bua.Profile` set on the
peer, so every attempt walks its ladder (a media-relay call, `webrtc-gw.exs`
style) — `fallback_on:`, the codes that walk it down (488 by default), and
`retry_on:`, the codes the hunt moves on for (the default above). Each
attempt is additionally clamped by the rung member's own `webrtc` flag (below).

### `Queue.SBB.queue/1` (block) and `announcement/3`

```elixir
use Kelix.Mod.Queue   # in the script: aliases Queue, requires Queue.SBB

state placing do
  Queue.SBB.queue()        # slug defaults to the Request-URI's user part

  on_events do
    {:queue, :connected, _} -> goto(connected, "an agent took the call")
    {:queue, :exhausted, _} -> scenario_success("no agent took the call")
    {:queue, :unknown_queue, %{slug: slug}} -> scenario_failure("no such queue")
    ...
  end
end
```

The whole hunt as one verb (lot A11): the block forwards to the queue, walks
the hunt the queue drives, answers the caller itself on the outcomes that end the
call (404/480/503/500), and returns `{:queue, :connected | :exhausted |
:unknown_queue | :empty | :unavailable | :caller_left | :failed, …}`.
`:caller_left` covers the three ways the caller can leave while waiting, without
losing their distinction:

- `%{cause: :cancelled, code: code}` — the caller sent CANCEL; `code` is the
  final response the attempt ended on (`nil` when there is no final response);
- `%{cause: :hung_up}` — the caller sent BYE while waiting;
- `%{cause: :gone, reason: reason}` — the caller's dialog ended without CANCEL
  or BYE, and `reason` explains why.

The reference scripts are `acd.exs` (ringback), `acd-media.exs` (183 + prompt +
`182` announcements) and `queue-with-auth.exs` (digest first, media relay with
the `:webrtc_if_supported` offer ladder, `@realm` choosing the challenged domain).

Two options take the block past the signalling relay:

```elixir
Queue.SBB.queue(
  media: {:mediaserver, inbound: [webrtc: :if_offered, media: :audio],
          outbound: [media: :audio], transcode: [audio: :avoid, video: :avoid]},
  profile: :webrtc_if_supported
)
```

- `media: {:mediaserver, …}` relays the media through a media server, both legs
  terminating there. The block connects the plane itself when the host has not
  connected one already, answers 503 when there is none, and releases what it
  connected on every exit that does not hand a live call over; from the
  `:connected` return on, the plane is the host's to bridge and release;
- `profile: :webrtc_if_supported` walks the offer ladder of `webrtc-gw.exs` on
  every attempt: WebRTC presumed on the agent, a 488 walking down to plain SIP,
  none of it visible to the caller. Only meaningful with `media:` set — refused
  otherwise — and each attempt is clamped by the rung member's `webrtc` flag: a
  member declared `webrtc: false` is offered plain SIP/RTP straight away.

```elixir
announcement(sip_ctx, slug, callid) ::
  {:ok, %{announce: _, position: _, waiting: _, wait: _, estimate: _}} | {:error, _}
```

The figures of the announcement document (annex below), read by the script
that sends the `182 Queued`.

### `agent_login/2,3` and `agent_logout/2,3`

```elixir
agent_login(sip_ctx, aor, opts \\ []) :: :ok | {:error, :unknown_queue | :not_a_member | :autologin | :bad_aor | :down | :timeout}
agent_logout(sip_ctx, aor, opts \\ []) :: :ok | {:error, :down | :timeout}
```

The agent login, called by the login scripts — `register-agent.exs` on the
REGISTER vector, `subscribe-agent.exs` on the SUBSCRIBE vector with
`queue: "<slug>"` — the member's `autologin` flag deciding which vector
applies. A login is an identity the digest proved (`auth_db`). On the REGISTER
vector, `register-agent.exs` refuses a digest/`To`/pinned-AOR mismatch with 403
even under a module-wide `warn`/`off` trunk policy. AORs compare without a
leading `sip:` scheme, case-insensitively, with configured domain aliases folded
to the nominal domain.

### `subscribe_queues/2` and `unsubscribe_queues/2`

```elixir
subscribe_queues(pid, domain) :: {:ok, %{owner: pid(), queues: [map]}} | {:error, :down | :timeout}
unsubscribe_queues(pid, domain) :: :ok | {:error, :down | :timeout}
```

The live view: the queues of `domain`, then a push on every change of a queue,
a waiting call, an active call or an agent's state. Reached from the control
surface as `Kelix.Control.subscribe_queues/2` (what kelescope displays).

## Control commands

`kelictl queue …` / `POST|GET|PUT|PATCH|DELETE /queues…`:

| Command | REST | What it does |
|---|---|---|
| `create domain=<d> slug=<s> …` | `POST /queues` | Declare a queue (201, 409 exists, 400 unknown domain); also `create <s>@<d> …` |
| `list [domain]` | `GET /queues` | List the queues, optionally of one domain |
| `show <d> <s>` | `GET /queues/:domain/:slug` | One queue: definition and members (404) — also `show <s>@<d>` |
| `update <d> <s> …` | `PUT/PATCH /queues/:domain/:slug` | Change a queue; the fields not given are kept; also `update <s>@<d> …` |
| `delete <d> <s>` | `DELETE /queues/:domain/:slug` | Delete a queue — also `delete <s>@<d>` |
| `member add <d> <s> <aor> [autologin=] [webrtc=] [ext_proxy1=] [ext_proxy2=]` | `POST /queues/:domain/:slug/members` | Add an agent (409 exists); also `member add <s>@<d> <aor>`. `ext_proxy1`/`ext_proxy2` declare an **external agent** (see below) |
| `member update <d> <s> <aor> [autologin=] [webrtc=] [ext_proxy1=] [ext_proxy2=]` | `PUT/PATCH /queues/:domain/:slug/members/:aor` | Change an agent's own fields (404 unknown member); the fields not given are kept, an empty `ext_proxy` clears it — the AOR and the autopause flag never change |
| `member rm <d> <s> <aor>` | `DELETE /queues/:domain/:slug/members/:aor` | Remove an agent; also `member rm <s>@<d> <aor>` |

The shell completion follows the same tokens: `kelictl queue show <TAB>` (and
create / update / delete / every member command) lists the existing queues as
`slug@domain`, and once the queue is typed, `kelictl queue member rm <s>@<d> <TAB>`
lists its members as `user@domain`. The module declares those vocabularies itself
(`values:` on the `slug` and `aor` arguments, answered by the `queue_refs/0` and
`member_aors/2` facades).

A queue follows its domain: deleting the ACD domain deletes its queues, and
deleting a users' domain removes its users from every queue.

### Queue fields

| Field | Default | Meaning |
|---|---|---|
| `strategy` | `longest_idle` | Distribution policy: `round_robin` or `longest_idle`. Both serve the callers first come, first served |
| `ring_timeout` | `15` | Seconds one agent rings before the next is tried |
| `wrapup` | `0` | Seconds an agent is left alone after a call, before it is offered the next one |
| `max_wait` | `0` (unbounded) | Seconds a caller may wait before the queue gives up |
| `join_empty` | `false` | May a caller join a queue with no agent logged in |
| `retry` | `5` | How many agents are tried before the call is failed |
| `autopause` | `false` | An agent who does not answer is paused automatically |
| `announce` | `0` (off) | Seconds between two estimated-wait announcements (`182 Queued`) to a waiting caller |

A member carries three flags: `autologin` — `true`: a REGISTER logs the agent in
(`register-agent.exs`); `false` (default): the login is the SUBSCRIBE to the
queue (`subscribe-agent.exs`) — `autopaused`, the queue's own pause flag — and
`webrtc` — `true` (default): the agent's device is presumed to do WebRTC;
`false`: it never does, and is offered plain SIP/RTP straight away when the
call relays media through a media server with an offer ladder (the block's
`:profile` option above), instead of being offered WebRTC first and falling
back on a 488. The flag is inert on a signalling relay. Login, presence, call
occupancy and wrap-up are runtime state and never reach the state file.

### External agents (behind a third-party proxy)

A member declared with `ext_proxy1=<slug>` (and optionally `ext_proxy2=<slug>`,
the fallback) is an **external agent**: it is not registered on this node but
behind a `sip-proxy` server of the queue's domain, declared in the
[sip_servers](sip_servers.md) module. The design is
[docs/design/acd-proxy-exterieur.md](../../design/acd-proxy-exterieur.md).

```
Usager ----> trunk SIP ---> kelixip (ACD) -----> proxy SIP ---> agent
```

* The AOR's domain does not have to be served by this node — it must be
  **covered by the proxy** (`ext_domain`, an `ext_domain_aliases`, or the host
  of one of its URIs). A local member (no `ext_proxy1`) on an unserved domain
  is still refused (`unknown_domain`).
* The member is added whatever the proxy situation; its `invalid` reason is
  computed at each sync and at each sip_servers change: no declared proxy
  covers the AOR's domain → `invalid` (visible in `show` and in the pushed
  rows). A proxy created afterwards makes the member valid by itself; a member
  is never removed automatically. An `invalid` member is not offered calls.
* The queue service attaches the member's AOR to its proxies
  (`sip_servers aor.add`, idempotent) so the proxy probes it and the watchers
  subscribe to it; the AOR is detached only when no member of any queue
  references the couple (proxy, AOR) any more.
* Presence, registration and occupancy are **read, not copied**: the proxy's
  `Link` probes (OPTIONS) and the `watch-remote-aor.exs` watchers (SUBSCRIBE
  presence + dialog) report to `Kelix.Mod.Presence` on the **queue's domain**,
  and the agents table reads that panel. For an external member the probed
  open/closed *is* its login. The dialog watcher's `on-the-phone` activity
  reads as `:on_call`.
* Calls go through the proxy: `SipServers.proxy_target/3` stamps the agent's
  AOR on the proxy's first reachable URI — the INVITE's R-URI stays the AOR,
  the destination is the proxy — with `ext_proxy2` as the fallback and
  `aor: nil` on the leg (the occupancy comes from the proxy's dialog report,
  not from a local leg).

Only `ext_proxy1`/`ext_proxy2` reach the state file; `invalid` is runtime
state, computed at read. `member update` edits those fields on an existing
member — declaring an external agent after the fact, moving it to another
proxy, or turning it back into a local one — and the sync that follows moves
the AOR attachments and re-computes the `invalid` reason.

## Events

`{:kelix_queues, …}` pushes to the subscribers of `subscribe_queues/2` (through
`Kelix.Control.subscribe_queues/2`): the queues of a domain, their waiting
calls, their active calls and the state of their agents, on every change. Each
waiting call in a pushed row carries its `position`, its `wait` in seconds, its
`caller` (the INVITE's From AOR, `nil` when the request carried no usable From)
and its `offered` agent (the AOR being rung, `nil` while the call is parked).
Each active call — answered, its caller process still alive — carries its
`caller` (the From AOR), its `agent` (the AOR that answered), its `wait`
(seconds from arrival to the answer) and its `talk` (seconds since the answer,
at push time); it leaves the list when the call ends. Each
member row carries `aor`, `autopaused`, `autologin`, `ext_proxy1`,
`ext_proxy2`, `webrtc` and its live `state` — `:invalid` for an external member whose
proxies do not cover its AOR's domain, `:on_call` for one whose activity is
`on-the-phone`.

## Examples

```toml
# config.toml
[module.registrar]
[module.presence]
[module.dialog_state]

[module.queue]
queue_file = "/var/lib/kelixip/queues.json"
poll_ms    = 1000
```

```toml
# domains.toml — the ACD domain serves the queue with the reference script,
# the agent login with the SUBSCRIBE vector
[[domain]]
name = "acd.example.com"

  [[domain.call]]
  default = true
  script  = "acd.exs"

  [[domain.presence]]
  event-package = "presence"
  subscribe     = "subscribe-agent.exs"
```

```bash
kelictl queue create domain=acd.example.com slug=support ring_timeout=20
kelictl queue member add acd.example.com support alice@example.com
```

```elixir
# acd.exs — the queue is the Request-URI's user part: support@acd.example.com
case Kelix.Mod.Queue.peer(sip_ctx, "support") do
  {:ok, peer} -> b2bua_forward(req, peer, false)
  {:error, :unknown_queue} -> b2bua_reply(req, 404, "Not Found")
  {:error, :empty} -> b2bua_reply(req, 480, "Temporarily Unavailable")
end
```

## Annex — the announcement document (`application/queue+xml`)

With `announce > 0`, a waiting caller is told where it stands: a `182 Queued`
at entry in the queue, then one every `announce` seconds, carrying this
document as its body (and a human-readable form of the same figures in its
reason phrase). All durations are whole **seconds**.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<queue xmlns="urn:ives:kelixip:queue:announcement"
       domain="acd.example.com" slug="support">
  <position>2</position>
  <waiting>3</waiting>
  <wait>47</wait>
  <estimate>180</estimate>
</queue>
```

| Element | Meaning |
|---|---|
| `position` | The call's 1-based rank in the waiting list — `1` is served next |
| `waiting` | How many calls are waiting in the queue, this one included |
| `wait` | How long this call has been waiting |
| `estimate` | Average length of the queue's last served calls (sliding window kept by the queue server), `0` when none was served yet |

The matching reason phrase of the `182` is the same figures in plain text,
e.g. `Queued: position 2 of 3, waited 47s, estimated wait 3min`.

Rules of emission (lot A10 of `docs/design/acd-plan.md`):

- the `182` is sent on the caller's INVITE **as long as no final response was
  sent** — the reference scripts stay on `183` early media until an agent
  answers, so the announcement rides the open INVITE transaction, keeps it
  alive (beside the periodic `180` of the waiting-media form), and never
  repeats the SDP of the `183`;
- if the scenario **has answered `200 OK`** (call already picked up, e.g. by
  an external SVI), no provisional can ride that INVITE any more: the same
  document is then sent **in-dialog, in an `INFO`** (`Content-Type:
  application/queue+xml`), every `announce` seconds — no REFER, no new call;
- the figures come from the queue server and are read by the script through
  `Kelix.Mod.Queue.announcement/2` (`position`, `waiting`, `wait`, `estimate`).
