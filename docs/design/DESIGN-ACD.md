# DESIGN-ACD.md — call queues

**Status: designed, not built. Target: 1.10.0. Build order in
[acd-plan.md](acd-plan.md).**

Automatic Call Distribution: a caller dials a queue, waits, and is connected to
the next available agent. The model is asterisk's `app_queue`.

## 1. Scope

A **queue** is a named object of one domain. It has members (agents) and a
distribution policy. That domain is dedicated to the queues, apart from the
domain of the users: `acd.example.com` next to `example.com` (decision 8).
Callers dial it and agents subscribe to it. A script hands a call to a queue; the queue decides who
rings, and when.

```elixir
state wait_invite do
  on_events do
    {:INVITE, req, _trans, _dlg} ->
      b2bua_reply(req, 180, "Ringing")

      case Kelix.Mod.Queue.peer(sip_ctx, "support") do
        {:ok, peer} ->
          b2bua_forward(req, peer, false)
          goto(hunting, "queued on support")

        {:error, :unknown_queue} ->
          b2bua_reply(req, 404, "Not Found")
          scenario_failure("no such queue")

        {:error, :empty} ->
          b2bua_reply(req, 480, "Temporarily Unavailable")
          scenario_success("no agent logged in")
      end
  end
end
```

In 1.10.0:

- a kelixip module, `Kelix.Mod.Queue`, and two scripts;
- queues and their members, created and edited through `kelictl` and the REST
  API;
- the queues, their waiting calls and the state of their agents, pushed to
  kelescope for a live view;
- the login of a member from its terminal, by a SUBSCRIBE to the queue (§5);
- two distribution policies, `round_robin` and `longest_idle`. Both serve the
  callers of a queue first come, first served;
- per-queue ring timeout, wrap-up time, maximum wait, behaviour when empty;
- the pause of a member, read from the presence it publishes;
- `autopause` of an agent who does not answer;
- a reference script, `acd.exs`: ringback first, then `183 Session Progress`
  and a prompt played in a loop until the call is connected or leaves the queue
  (§8);
- estimated-wait announcements sent to the caller (§7);
- the `Queue.SBB.queue()` block (§9).

Not in 1.10.0:

- the integration with [QueueMetrics](https://www.queuemetrics.com/), through
  its API;
- NOTIFY to the agents about the queues they subscribed to: number of calls,
  state of the agents;
- `ringall`, penalties, priorities between callers, score-based routing;
- call pickup;
- queues shared across nodes. Queue state is per node and in memory; sharing it
  is part of the high-availability work planned for 2.0.0.

## 2. What it is built on

Everything a queue needs to decide already exists. The module adds the object
and the decision, and nothing else.

| Need | Provided by |
|---|---|
| hand targets out one at a time, let the caller wait, release a reservation | `SIP.B2bua.TargetProvider`, [DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md#55-forking--the-kamailio-tm-model) |
| ring each target for a bounded time | `b2bua_ring_timeout/0`, `b2bua_try_next/0` |
| where an agent is reached | `Kelix.Mod.Registrar.targets/2` |
| is the agent on a call | `Kelix.Mod.DialogState.subscribe_dialogs/2`, [DESIGN-PRESENCE.md](DESIGN-PRESENCE.md#call-occupancy) |
| is the agent present, does it ask for a pause | the composite presence, `Kelix.Mod.Presence` |
| a module stating the presence of a resource it owns | `Kelix.Mod.Presence.report/5`, as `mcu_presence` does |
| persistent objects fed by kelictl and the API | the pattern of `Kelix.Mod.Mcu.Store` and `Kelix.Mod.SipServers.Store` |

## 3. Decisions

### Decision 1 — the queue is a target provider; the scenario runs the hunt

`Kelix.Mod.Queue` implements `SIP.B2bua.TargetProvider`. The scenario process
owns both legs and walks the hunt, as for any B2BUA call. The queue never
originates a leg and never touches media.

The alternative was a queue process that calls the agent itself and tells the
scenario `{:queue_connected, …}`. It would need a second B2BUA inside the
module, and the caller's CANCEL would have to cross two processes to stop one
ringing phone.

### Decision 2 — membership is declared, login is a subscription, the rest is read

Three different things decide whether an agent can take a call.

**Membership** is declared by an operator, and kept in the state file.

**Login** is the agent's, in the mode its membership declares (§5): a live
subscription to the queue — or, for a member with `autologin: true`, a live
registration. It is runtime state. A restart logs every agent out until its
terminal subscribes again — or registers again.

**Availability** is read, never declared to the queue:

| Condition | Read from |
|---|---|
| is a member | the queue's own state |
| is logged in | the queue's own state, set by the login script |
| is not paused by the queue | the queue's own state (`autopause`) |
| is present and asks for no pause | the composite presence |
| is not on a call | no live dialog for the AOR in the dialog feed |
| is out of wrap-up | the queue's own state |
| is not being offered another call | the reservation table (decision 3) |

An agent **pauses itself** by publishing `open` with the RPID activity `away`,
`busy` or `do-not-disturb`. It is absent when its presence is `closed`.

Both readings — "is this document available", "does it ask for a pause" —
belong to `SIP.Presence.Doc`, not to the queue.

A pause set by the queue cannot live in presence: a reported state ranks below
a live publication, so the terminal's own `open` would cancel it. `autopause`
is therefore a flag of the queue.

An agent is busy as soon as one dialog of its AOR exists, in any state. Waiting
for `confirmed` would offer a second call to a phone that is already ringing.

### Decision 3 — one process per queue, one table of agents

- `Kelix.Mod.Queue.Server`, one per queue, registered under `{domain, slug}`.
  It holds the members, the waiting calls, and the counters. `next_target/3` of
  one queue never waits behind another queue.
- `Kelix.Mod.Queue.Agents`, one for the module. It subscribes to the dialog
  feed and to the presence of each domain that has a queue, and keeps one ETS
  row per agent. Queue servers read that table.

An agent may belong to several queues. A reservation is therefore taken in the
shared table with `:ets.insert_new/2`, keyed on the AOR: two queues asking at
the same instant cannot both get the same agent.

### Decision 4 — the policy decides which call gets which agent

Each waiting call polls: the hunt answers `{:wait, ms}` and the scenario asks
again. Polling alone serves whoever asks first after an agent frees up.

The queue server therefore keeps every waiting call, from its first
`next_target/3`, and asks the policy: given these calls and these available
agents, which call gets which agent. A call that is not chosen is answered
`{:wait, poll_ms}`.

`round_robin` and `longest_idle` serve the calls in arrival order. This is a
property of these two policies, not of the queue: score-based routing will
choose otherwise, and must change nothing outside the policy.

A call leaves the list on `attempt_ended/3` with `{:answered, _}` or
`:abandoned`. The server also monitors the calling process, so a scenario that
dies without saying so does not hold its place for ever.

`poll_ms` is 1000 by default. It bounds how long a free agent stays idle while
a caller waits.

### Decision 5 — the queue names the agent, the registrar names the devices

A login is the AOR's, not a device's. The queue chooses an AOR, and
`Kelix.Mod.Registrar.targets/2` turns it into contacts, as for a direct call:
an agent with a desk phone and a softphone rings on both.

The provider contract is extended for this (framework change):

```elixir
{:ok, target, ring_timeout: 15_000, aor: %SIP.Uri{}}
```

- `target` may be a **rung**, a list of URIs dialled together;
- `aor:` stamps the leg for this attempt (`SIP.Dialog.set_remote_aor/2`).

Without the stamp the agent's leg reports nothing, and the queue never learns
that its own call ended. The stamp is per attempt: a leg keeps its dialog across
the targets of a hunt, so each new target replaces the previous stamp.

### Decision 6 — queues live in a state file

`/var/lib/kelixip/queues.json`, one file for the node, rewritten atomically on
every change, read at start. Same rules as the conference and SIP-server
stores: tolerant per row, strict per file, a version number.

The file holds definitions, members and a member's `autopause` flag. It holds
no runtime state: no login, no waiting call, no counter, no wrap-up timer.

A queue follows its domain: deleting the ACD domain deletes its queues, and
deleting a users' domain removes its users from every queue.

### Decision 7 — the script chooses how the caller waits

The queue does not answer the caller and plays nothing. Two ways to wait, both
the script's:

- **ringback**: `180 Ringing`, no media;
- **early media**: `183 Session Progress` with SDP, and a prompt in a loop. The
  call is not answered, so the caller is not billed while waiting.

In both, the INVITE has no final response while the caller waits. A proxy
cancels such an INVITE after about three minutes (RFC 3261 timer C), and resets
that timer on every `101..199` response (§16.6). The script therefore sends a
provisional response at a period under three minutes. The announcements of §7
do exactly that.

### Decision 8 — the queues have a domain of their own

Every ACD operation goes to a dedicated domain, a sub-domain of the users'
domain by convention:

```toml
[[domain]]
name = "acd.example.com"

  [[domain.call]]
  default = true
  script  = "acd.exs"

  [[domain.presence]]
  event-package = "presence"
  subscribe     = "subscribe-agent.exs"
```

- A queue and a user never share a name: `support@acd.example.com` is a queue,
  `support@example.com` is whoever it is.
- The whole wiring of the ACD is one domain block, with its own scripts and its
  own `max_calls`.
- The users' domain is untouched.

The alternative keeps the queues in the users' domain and routes by the user
part, with a `[[domain.presence.subscribe]]` rule and a `[[domain.call]]` rule.
It needs no extra name, but it needs a naming convention for the queues, and one
rule per function to maintain.

What the dedicated domain costs:

- **A queue lives in one domain and its agents in another.** A member is a full
  AOR, `alice@example.com`. In the ACD scripts `sip_ctx.domain` is the ACD
  domain, so everything about an agent names the agent's domain explicitly: the
  realm of the digest, the presence, the registrar lookup, the dialog feed.
- **The name must exist**: a DNS record, and a certificate that covers it for
  TLS and WSS.
- **The terminal must reach it.** A terminal that sends every request through
  its registered connection needs nothing. One that resolves the Request-URI
  itself opens a second connection to the node.

## 4. The queue

| Field | Default | Meaning |
|---|---|---|
| `slug` | required | name, unique in the domain; the user part agents subscribe to |
| `domain` | required | the ACD domain the queue is dialled and subscribed on |
| `strategy` | `longest_idle` | `round_robin` or `longest_idle` |
| `ring_timeout` | 15 | seconds one agent rings |
| `wrapup` | 0 | seconds an agent rests after a queue call |
| `max_wait` | 0 | seconds a caller waits; 0 is no limit |
| `join_empty` | `false` | accept a caller when no member is logged in |
| `retry` | 5 | seconds before agents who did not answer are tried again |
| `autopause` | `false` | pause an agent who lets a call ring out |
| `announce` | 0 | seconds between two announcements; 0 is none |

A member is `%{aor:, autopaused:, autologin:, webrtc:}` (plus the `ext_proxy1` /
`ext_proxy2` slugs of an external agent, `acd-proxy-exterieur.md`): a full AOR,
`alice@example.com`, on a domain this node serves, the queue's own `autopaused`
flag, its login mode — `autologin: true` means register = login
(`register-agent.exs`), `false` (the default) means login by SUBSCRIBE
(`subscribe-agent.exs`) — and its `webrtc` flag, `true` by default: whether the
agent's device is known to do WebRTC. The members of one queue may be on
several domains. AOR comparison ignores a leading `sip:` scheme, is
case-insensitive and folds configured domain aliases to their nominal name:
declaring `sip:alice@alias.example` and `alice@example.com` names the same member,
not two rows. When `queue_file` is
restored, identical rows that collapse to one canonical AOR are merged;
contradictory duplicates are logged and that queue entry is skipped rather than
resolved by file order.

**`webrtc: false` — a device that never does WebRTC.** When a call reaches the
queue through a media server with an offer-profile ladder (the block's
`:profile` option, §9), the queue server stamps the flag on each attempt it
hands out (`webrtc:` in the attempt options, [DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md)
§5.8): the framework offers that member plain SIP/RTP straight away instead of
offering WebRTC first and walking down on a 488. The flag is data about the
member, stamped unconditionally — it is inert when no offer is generated (a
signalling relay), and each attempt is clamped by its own flag against the
peer's base profile.

**`round_robin`**: the member after the last one offered a call, in member
order.

**`longest_idle`**: the member whose last queue call ended earliest. A member
who never took a call comes first.

**One call, one round.** A call keeps the list of agents it already tried. An
agent in that list is not offered the same call again until every available
member was tried; the list is then cleared and the call waits `retry` seconds.

**Leaving without an agent.** The queue answers `:exhausted` when `max_wait`
is over, or when no member is logged in and `join_empty` is false. The scenario
sees `{:outbound, {:serial_exhausted, at}}` and decides what the caller gets.

**Wrap-up.** It starts when the last dialog of an agent who answered a queue
call terminates. It applies to queue calls only.

**Autopause.** It is lifted by `member unpause`, or when the agent publishes
`open` with no pausing activity.

## 5. The script interface

```elixir
@spec peer(%SIP.Context{}, String.t()) ::
        {:ok, %SIP.B2bua.Peer{}} | {:error, :unknown_queue | :empty | :down | :timeout}

@spec agent_login(%SIP.Context{}, aor :: %SIP.Uri{}, keyword()) ::
        :ok | {:error, :unknown_queue | :not_a_member | :autologin | :down | :timeout}

@spec agent_logout(%SIP.Context{}, aor :: %SIP.Uri{}, keyword()) :: :ok | {:error, :down | :timeout}
```

`agent_login/3` and `agent_logout/3` are ONE function called by both login
scenarios: `register-agent.exs` calls them without `queue:` (the REGISTER
vector), `subscribe-agent.exs` with `queue: "support"` (the SUBSCRIBE vector).

The peer carries `provider: {Kelix.Mod.Queue, server}`, `fork: :serial`,
`notify_progress: true` and `retry_on: [400..599, 603]` — the framework's
default retry range stops at 599, and a handset that presses Decline sends a
603, which would otherwise be relayed to the caller and cut the call instead
of ringing the next agent. The script reads the hunt through the progress
events it already knows.

**Login.** An agent logs in with

```
SUBSCRIBE sip:support@acd.example.com
From: <sip:alice@example.com>
Event: presence
```

which is what a terminal sends when the queue is added to its contacts.
`subscribe-agent.exs` handles it:

1. it authenticates the subscriber, on the realm of the agent's domain and not
   of the ACD domain. The AOR logged in is the one the digest proved, never a
   `From` or a `P-Asserted-Identity`;
2. it calls `agent_login(sip_ctx, aor, queue: "support")`; a subscriber who is
   not a member is refused, and so is a member declared `autologin`
   (`{:error, :autologin}`);
3. it calls `agent_logout(sip_ctx, aor, queue: "support")` when the
   subscription ends: `Expires: 0`, expiry, a dead flow.

The lifetime of the login is the lifetime of the subscription. A terminal that
disappears is logged out when its subscription expires.

**Autologin.** A member declared `autologin: true` logs in by registering: the
users' domain runs `register-agent.exs` (registrar-chat.exs plus the login
hooks), which calls the SAME `agent_login(sip_ctx, aor)` — without `queue:` —
after each 200 OK that leaves the AOR registered, and `agent_logout(sip_ctx, aor)`
on an un-REGISTER, a lost connection or a lapsed registration. The module applies
the register vector only to the members declared autologin — for anyone else it
answers `:ok` and does nothing — and the SUBSCRIBE vector only to the members
without the flag. The lifetime of the login is then the lifetime of the
registration. Before every save or Queue hook, the script requires the current
digest to prove the current `To` and that AOR to match the first AOR pinned to the
dialog. A mismatch answers 403 even under `warn`/`off`: those trunk exceptions
never reuse an earlier agent proof on a refresh.

The queue states its own presence with `Kelix.Mod.Presence.report/5`, driven by
its agents rather than by its existence, so a watcher of `sip:<slug>@<domain>`
(an agent's login SUBSCRIBE, a BLF key) reads the queue's availability:

| The queue's agents | The state reported |
|---|---|
| one can take a call (the server's availability fold) | `open` |
| none can, but at least one is still logged in (pause, wrap-up, ringing included) | `open` + RPID `busy` |
| none is logged in at all | `closed` |
| the queue is deleted | withdrawn (`nil`) — noresource |

Only a change of the mapped state is reported (`mcu_presence`'s pattern), and a
presence restart wiped every report, so the service says every queue again. The
availability reading is the server's own fold (`Server.available?/3`), so the
presence cannot drift from the distribution.

## 6. Control and observation

```
kelictl queue create domain=acd.example.com slug=support ring_timeout=20
kelictl queue list [domain]
kelictl queue show acd.example.com support
kelictl queue show support@acd.example.com   # same: one token binds slug and domain
kelictl queue update acd.example.com support wrapup=10
kelictl queue delete acd.example.com support
kelictl queue delete support@acd.example.com  # same
kelictl queue member add acd.example.com support alice@example.com [autologin=true]
kelictl queue member add support@acd.example.com alice@example.com  # same: queue first, then the aor
kelictl queue member rm support@acd.example.com alice@example.com
kelictl queue member unpause support@acd.example.com alice@example.com
```

Declared through `describe_control/0`, so the REST API has the same commands.

`show` is whole: the definition, each member with its state (`available`,
`ringing`, `on_call`, `wrapup`, `paused`, `absent`, `logged_out`), the
waiting calls with their position, wait, caller (the From AOR) and offered
agent (the AOR being rung, `nil` while parked), and the active calls —
answered, their caller process still alive — with their caller, agent, wait
(seconds from arrival to the answer) and talk (seconds since the answer).

**Push.** `Kelix.Control.subscribe_queues(pid, domain)` answers the queues of a
domain as `show` renders them, then pushes
`{:kelix_queues, domain, {:upsert, row}}` and
`{:kelix_queues, domain, {:remove, slug}}`. A row is whole, never a diff. A call
being answered moves it from `waiting` to `active`, and its end removes it from
`active`: both push the row.

## 7. Announcements to the caller

The queue estimates the wait of a call from its position and from the average
length of the last queue calls. The script sends it to the caller at entry, then
every `announce` seconds, in a `182 Queued`.

RFC 3261 §21.1.4 defines `182` for this: the reason phrase may give the status
of the queued call, and the server may send several. Every terminal accepts it,
and it resets the proxies' timer C.

The same response carries the estimate twice: in its reason phrase, for a
person or a log, and in an XML body, for a terminal that displays the wait.

```
SIP/2.0 182 3 calls queued; expected waiting time is 2 minutes
Content-Type: application/vnd.kelixip.queue-info+xml
Content-Disposition: render;handling=optional

<queue-info xmlns="urn:kelixip:queue-info" queue="support">
  <position>3</position>
  <estimated-wait>120</estimated-wait>
</queue-info>
```

No RFC and no Internet-Draft defines this document, so the media type and the
schema are ours. `handling=optional` tells a terminal that does not know the
type to ignore the body.

A `182` is not retransmitted: a lost one is a lost announcement, and the next
period sends the current estimate. An equipment between the node and the caller
may drop the body or rewrite the reason phrase. The announcement is information,
and nothing in the call depends on it.

The body is not sent in an `INFO`. An `INFO` is an in-dialog request, sent here
before the answer: it would need its own transaction, the negotiation of an
Info Package (RFC 6086), and possibly a reliable provisional response.

## 8. The reference script

`acd.exs` ships in two steps.

**Ringback.** `180`, `Kelix.Mod.Queue.peer/2`, `b2bua_forward/3`, then the
`proceeding` state of `customer-service.exs` with two additions: on
`{:serial_waiting, ms, _}` it asks again after `ms`, and its `after` is the ring
timeout the queue asked for. This works on the framework as it is.

**Early media.** The caller is answered `183` with SDP, hears a prompt in a
loop, and is bridged when an agent answers. This needs the framework to forward
a call whose inbound leg already holds a media connection of its own. That is
not proven today; the plan starts the step with a test that proves it or names
what is missing.

## 9. The block

`Queue.SBB.queue()` makes a queue one line of a script:
`Kelix.Mod.Queue.SBB.Queue` (lot A11) is the states of `acd.exs` from the
forward to the agent's ACK — the queue lookup and forward, the hunt, the
cancelling, the ACK — and its return contract (`{:queue, :connected | :exhausted
| :unknown_queue | :empty | :unavailable | :caller_left | :failed, …}`) is what
those states end on; the outcomes that end the call are answered by the block
itself (404/480/503/500). `:caller_left` keeps the three caller-departure causes
in its data: `%{cause: :cancelled, code: code}` after CANCEL, `%{cause: :hung_up}`
after BYE, or `%{cause: :gone, reason: reason}` when the dialog ends without
either. `acd.exs` is rewritten on it; `queue-with-auth.exs` adds
`AuthDb.SBB.authenticate(realm: @realm)` in front and enables the media relay
with `:webrtc_if_supported`, `@realm` choosing the challenged domain (nil: the
served domain, `:from_domain`: the caller's own, or an explicit domain).

**Media relay.** Two options extend the block past the signalling relay:

- `media: {:mediaserver, …}` — both legs terminate their media on a media
  server. The block connects the plane itself when the host has not connected
  one already (the `acd-media.exs` pattern), answers 503 when there is none,
  and releases what it connected on every exit that does not hand a live call
  over (`cleanup/1`); from the `:connected` return on, the plane is the host's
  to bridge and release;
- `profile: :webrtc_if_supported` — every attempt walks the offer ladder of
  `webrtc-gw.exs` ([DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md) §5.8): WebRTC
  presumed on the agent, a 488 walking down to plain SIP, none of it visible to
  the caller. Only meaningful with `media:` set — refused otherwise — and each
  attempt is clamped by the rung member's `webrtc` flag (§4): a member declared
  `webrtc: false` is offered plain SIP/RTP straight away.

## 10. Configuration

```toml
[module.queue]
queue_file = "/var/lib/kelixip/queues.json"
poll_ms    = 1000
```

`validate_config/1` refuses the block without `registrar`, `presence` and
`dialog_state`. Without `queue_file` the queues live in memory and a restart
forgets them; the module says so at start.

The module is packaged apart, as every module is: `kelixip-mod-queue`.

## 11. Not built

- **Other policies.** `ringall` needs a provider that hands out a rung of
  several agents and a reservation on each. Score-based routing is a policy
  (decision 4).
- **Trunk members.** A member is a served AOR. An agent on an external number
  has no presence and no stamped dialog on this node.
- **A wake-up instead of a poll.** The queue could tell the chosen call that an
  agent is free. Polling costs one call per second per waiting caller.

## 12. Invariants

1. **The queue never holds a leg.** It answers questions; the scenario acts.
2. **A reservation is always released**, by `attempt_ended/3` or by the death of
   the process that took it.
3. **An agent's state is read, not copied.** Presence, registration and call
   occupancy stay with the modules that own them; the queue stores only what it
   alone knows: membership, login, autopause, wrap-up, last call.
4. **The order between callers is the policy's.** No caller is served because it
   polled at the right moment.
5. **The state file holds no runtime state.**
6. **A login is an identity the digest proved.**

