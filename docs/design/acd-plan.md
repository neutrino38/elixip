# acd-plan.md — the build order of call queues

**Status: all lots A1–A11 done. Target: 1.10.0. Design in
[DESIGN-ACD.md](DESIGN-ACD.md). Scope and decisions as of 2026-11-19. One
point is open (§4); it blocks nothing.**

## 1. What exists

Checked in the code on 2026-11-19.

- **The provider hunt.** `SIP.B2bua.TargetProvider`, `%SIP.B2bua.Hunt{}`,
  `b2bua_try_next/0`, `b2bua_ring_timeout/0`, the `:serial_*` progress events.
  Covered by `apps/elixip2/test/b2bua_provider_test.exs`, with a `FakeQueue`:
  waiting, moving on, exhaustion, release of the reservation on abandon and on
  teardown.
- **A scenario that hunts**, and sends several provisional responses on one
  INVITE. `apps/elixip2/scenarios/customer-service.exs`, over a static list.
- **The dialog feed.** `Kelix.Mod.DialogState.subscribe_dialogs/2`: a snapshot,
  then one row per change, the last one `terminated` with its `event`.
- **The composite presence.** `Kelix.Mod.Presence.state_of/2` and
  `subscribe_presentities/2`. A registered user who publishes nothing is `open`.
- **A module stating the presence of a resource it owns.**
  `Kelix.Mod.Presence.report/5`, used by `mcu_presence` for conferences.
- **The subscription layer.** A SUBSCRIBE is routed by the host of its R-URI to
  a domain, then by `Event` to a `[[domain.presence]]` block, then by rules on
  the user part to a script.
- **The realm of a digest** is the domain of the `From` for every request but
  REGISTER ([DESIGN-AUTH.md](DESIGN-AUTH.md)), so a user of `example.com` can
  be challenged on a request sent to `acd.example.com`.
- **A literal domain name wins over a wildcard alias** (`Kelix.Domains.lookup/2`):
  `acd.example.com` can be declared next to a domain aliased `*.example.com`.
- **The registrar targets.** `Kelix.Mod.Registrar.targets/2` takes a domain and
  a request, reads the AOR in the Request-URI, and returns a peer whose `uris`
  are rungs and whose `aor` stamps the leg.
- **The object store pattern.** `Kelix.Mod.Mcu.Store`,
  `Kelix.Mod.SipServers.Store`: one JSON file, atomic write.
- **The control surface.** `describe_control/0` and `handle_control/2` give
  kelictl and the REST API from one declaration.
- **Early media on a B2BUA call**, `early_media: true`: the callee's `18x` SDP
  is bridged to the caller before the answer.

## 2. What is missing or unknown

Each item is the first step of the lot that needs it.

1. **A provider target is one URI, and the stamp is on the peer** (framework).
   `arm_target/4` builds `%Peer{hunt.peer | uris: [uri]}`: the `aor` is the
   peer's, fixed for the hunt. A queue hands out a different agent at each
   attempt, so the leg must be stamped per attempt, and the target must be able
   to be a rung. Lot A1.
2. **The targets of an AOR, without a request that names it** (kelixip). The
   queue chooses `alice@example.com`; the caller's request names the queue. The
   registrar has no lookup by AOR for a B2BUA peer. Lots A1 and A4.
3. **Knowing that a subscription ended.** Answered in lot A5: the notifier
   dialog hands the script exactly one `:subscription_terminated` event —
   `Expires: 0`, expiry, its own end all take that path — plus
   `{:dialog_terminated, _, :transport_down}` for a dead flow, as
   `presence-subscribe.exs` already handles them.
4. **Forwarding a call that already has its own media is not proven**
   (framework). The waiting prompt needs the inbound leg answered `183` with a
   media connection, a player on it, then a forward that reuses this connection
   and a bridge when the agent answers. No test does that. Lot A8.
5. **A provisional response with a body that is not SDP.** The announcement
   is a `182` carrying XML. Answered in lot A10: `reply_invite_with_body/3`
   takes any integer code, a reason phrase and an arbitrary body; no SDP is
   added to a `182`.

## 3. Lots

Each lot ends green in isolation, as the repository's test rule says. A lot is
one deliverable commit.

Lots A1 to A7 make the first usable ACD. A8 to A11 each add one feature and can
move to a later release without touching the others.

### A1 — framework: a provider names a rung and an AOR

`apps/elixip2`.

- `next_target/3` may answer `{:ok, target, opts}` where `target` is a URI or a
  list of URIs, and `opts` may carry `aor: %SIP.Uri{}`.
- The leg is stamped with that AOR at each attempt; an attempt without `aor:`
  clears the stamp of the previous one.
- `attempt_ended/3` keeps its shape. For a rung, the URI reported is the one
  that answered, or the first one.

Proves: in `b2bua_provider_test.exs`, a rung of two is dialled together and the
first 2xx wins; `SIP.Dialog.info/1` of the leg shows the AOR of the second
attempt after the first was refused.

### A2 — the object: queues, members, the store

`apps/kelix_modules`, `Kelix.Mod.Queue` and `Kelix.Mod.Queue.Store`.

- The module, `validate_config/1` (refuses without `registrar`, `presence`,
  `dialog_state`), the supervision tree, one `Queue.Server` per queue.
- The definition and its defaults; `strategy` takes `round_robin` or
  `longest_idle`; the state file.
- A queue lives in an ACD domain. A member is a full AOR on a domain the node
  serves; another one is refused.
- A queue is deleted with its domain; a member is removed with its own.
- Control: `create/list/show/update/delete`, `member add/rm` (CLI: `queue create …`, `queue member add …`).

Proves: a queue survives a module restart with its members; a malformed row is
skipped and the others load; the REST and kelictl renderings.

### A3 — the agents table

`Kelix.Mod.Queue.Agents`.

- Subscribes to the dialog feed and to the presence of each domain that has a
  member; follows a domain added later.
- One ETS row per member: logged in, present, paused, live dialogs, reservation.
- `SIP.Presence.Doc` gains two readings: "is this document available" (`open`),
  and "does it ask for a pause" (`open` with the RPID activity `away`, `busy` or
  `do-not-disturb`).
- Resubscribes when `presence` or `dialog_state` restarts.

Proves: a member goes `absent → available → ringing → on_call → available`
through a real registration and a real call
(`dialog_state_e2e_test.exs` is the model); a member who publishes `away` is
`paused`, and `available` again when it publishes plain `open`; two concurrent
reservations of one agent, one wins.

To check during the lot: the activities Linphone and Trix actually publish.

### A4 — distribution

`Kelix.Mod.Queue.Server` as a `TargetProvider`, and `Kelix.Mod.Queue.peer/2`.

- **The policy decides the pair, not only the agent.** One function takes the
  waiting calls and the available agents, and answers which call gets which
  agent. The queue server holds no ordering of its own. `round_robin` and
  `longest_idle` both serve the calls in arrival order; a score-based policy
  will not, and must not need a change outside that function.
- `round_robin`: the member after the last one offered a call, in member order.
  `longest_idle`: the member whose last queue call ended earliest.
- The per-call round and `retry`.
- `ring_timeout`, `aor:` and the rung from the registrar (item 2 of §2).
- `max_wait`, `join_empty`: `:exhausted`.
- Wrap-up.
- The calling process is monitored.

Proves, with the mockup transports and one peer per agent:
two callers and one agent, the first caller is served first whatever the
polling order; three calls over three agents follow the member order under
`round_robin`; an agent who does not answer is skipped for that call and gets
the next call; an agent in wrap-up is not offered a call; a caller who cancels
frees its place and its reservation; an agent in two queues is offered one call.

### A5 — agent login

- First, item 3 of §2: where the end of a subscription is seen.
- The ACD domain block: `acd.exs` for calls, `subscribe-agent.exs` for the
  `presence` package.
- ONE login function of the ACD module, `Kelix.Mod.Queue.agent_login/3` and
  `agent_logout/3` (opts: `queue:`), called by BOTH login scenarios.
- The queue states its presence with `Kelix.Mod.Presence.report/5`, driven by
  its agents: `open` while one member can take a call, `open` + RPID `busy`
  while none can but one is still logged in, `closed` when none is — only on
  change, withdrawn on delete (`queue_presence_test.exs`).
- `subscribe-agent.exs`: authenticates the subscriber on the realm of its
  own domain (`AuthDb.SBB.authenticate(realm: :from_domain, code: 401)`), refuses a subscriber who is not a member, logs
  the proven AOR in with `agent_login(ctx, aor, queue: slug)`, and logs it out
  with `agent_logout(ctx, aor, queue: slug)` when the subscription ends.
- **The autologin mode**: a member flag `autologin` (default `false` = login by
  SUBSCRIBE) says that a REGISTER is the login. `register-agent.exs` on the
  users' domain is `registrar-chat.exs` plus the SAME function called on the
  register vector — `agent_login(ctx, aor)` after each 200 OK that leaves the
  AOR registered, `agent_logout(ctx, aor)` on an un-REGISTER, a lost
  connection or a lapsed registration; the module applies that vector only to
  the members declared autologin.
- The wiring in `domains.toml.example`.
- The login is runtime state: a restart logs every agent out until its terminal
  subscribes again — or registers again, when autologin.

Proves: a member who subscribes is offered calls; one who lets the subscription
expire is not; a subscriber who is not a member is refused; an identity carried
by `P-Asserted-Identity` alone is not accepted; an agent of `example.com` is
challenged on the realm `example.com` for a SUBSCRIBE sent to
`acd.example.com`. In autologin mode: a member who registers is offered calls;
one whose registration lapses — or who un-REGISTERs — is not; a member without
the flag is not logged in by its REGISTER.

To check during the lot: that Linphone subscribes to a contact on another
domain through its registered connection, and what it does when refused.

### A6 — `acd.exs`, ringback

`apps/kelix_modules` scripts and their test, on the model of
`direct_call_script_test.exs`.

- `180`, `Kelix.Mod.Queue.peer/2`, `b2bua_forward/3`, the hunt.

Proves, end to end on a kelixip node under test: a call to the queue rings the
logged-in agent and is bridged; with no agent the caller waits and is served
when one logs in; `max_wait` ends the call with a final response.

### A7 — the push

- `Kelix.Control.subscribe_queues/2` and the `{:kelix_queues, …}` push: the
  definition, each member with its state, the waiting calls with their position,
  wait, caller (From AOR) and offered agent.

Proves: a subscriber receives the row at each member state change and at each
call entering or leaving.

**End of the first usable ACD.**

### A8 — waiting media

**Done.** §2 item 4 was already proven by the framework — no framework piece
was missing: `reply_invite_with_sdp(183, …)` negotiates the inbound leg, and
`b2bua_forward/3` with `{:mediaserver, …}` reuses that same peer connection
(`get_sdp_answer/3` reuses the stored handle).

- First a test in `apps/elixip2`, for item 4 of §2: answer `183` with media,
  play a prompt, forward with a provider that waits then names a target, stop
  the prompt and bridge on the agent's `200`. It passes, or names the framework
  piece to build here.
  → `apps/elixip2/test/b2bua_waiting_media_test.exs`, on the fixture
  `test/support/scenarios/b2bua_waiting_prompt.exs`.
- Then the second form of `acd.exs`: `183`, the prompt in a loop, and a
  provisional response at a period under three minutes.
  → `apps/kelixip/scripts/acd-media.exs` (`Kelix.ACDMedia`): 183 with the media
  server's SDP, `media_play(prompt, leg: :inbound, loop: true)`, a 180 at
  least every 60 s while parked, the prompt stopped before the 200 is relayed,
  and `media_stop(kind: :player)` + `media_cleanup_ressources()` on every exit.
  It ships with `kelixip-mod-queue`: the `acd*.exs` globs already cover it in
  `packaging/rpm/kelixip.spec` and `packaging/build-deb.sh`, `%config(noreplace)`.

Proves: the caller hears the prompt until the agent answers, then the agent; a
caller who cancels while waiting releases everything on the media server.
→ framework level: player started/stopped, reservation `:abandoned` reported,
  same media connection reused (`b2bua_waiting_media_test.exs`); end to end on
  a kelixip node: 183 with OUR SDP, bridge on the agent's 200, CANCEL while
  parked → 487 and the queue's waiting list empties
  (`apps/kelix_modules/test/queue_acd_media_script_test.exs`).

### A9 — `autopause`

**Done.** §4 point 1 is decided as proposed: the ring timeout only.

- A queue option, off by default: an agent who lets a call ring out is paused.
  `Server` excludes `autopaused` members from `available_agents/1`, and on
  `{:no_answer, _}` (never `{:rejected, _, code}` — a 486/603 is an answer) with
  `autopause` on it tells the service `{:autopause, key, aor}`.
- The flag is the queue's, kept in the state file: the service sets
  `member.autopaused`, persists and re-syncs the server, which renders the
  member `:paused` in the row. Lifted by `member unpause`
  (`kelictl queue member unpause`), or by the agent publishing `open` with no
  pausing activity — the service subscribes the members' presence panels and
  lifts the flag on such a push (`lift_autopause/2`, reading the document the
  same way the agents table does).

Proves: the agent is not offered the next call; it is after `member unpause`,
and after it publishes `open` — and a pausing activity does not lift it.
→ `apps/kelix_modules/test/queue_autopause_test.exs` (5 tests).

### A10 — announcements

**Done.** Item 5 of §2 was already answered by the framework:
`reply_invite_with_body/3` takes any integer code, a reason phrase and an
arbitrary body — no SDP is added to a `182`.

- The estimate: the queue server keeps the lengths of the last
  `@duration_window` (20) served calls (`call_durations`, fed on
  `{:answered, _}` from `offered_at`) and answers
  `Server.announcement(key, callid)` with `position` (1-based rank in the
  waiting list), `waiting`, `wait` and `estimate` (average, whole seconds, `0`
  when none) — exposed to scripts as `Kelix.Mod.Queue.announcement(ctx, slug,
  callid)`.
- `acd-media.exs` sends the `182 Queued` at entry (first parked poll) then every
  `announce` seconds, with the document of `docs/kelixip/modules/queue.md`'s
  annex (`application/queue+xml`) as body and the same figures in the reason
  phrase. The SDP of the earlier `183` is not repeated.
- **Decided (SVI use case):** the `182` rides the caller's INVITE only while no
  final was sent — the reference scripts stay on `183` early media until an
  agent answers, which is how an SVI-then-queue flow is wired. If the scenario
  HAS answered `200 OK`, no provisional can ride that INVITE any more: the
  same document is then sent in-dialog in an `INFO`
  (`application/queue+xml`) every `announce` seconds — no REFER, no new call.

Proves: the `182` at entry and at each period, with the position of the call,
the reason phrase and the body; the SDP of the earlier `183` is not sent again.
→ `apps/elixip2/test/reply_182_body_test.exs` (182 + reason + XML body, no SDP),
`b2bua_waiting_media_test.exs` (182 after the 183 on the same INVITE), and
`apps/kelix_modules/test/queue_announce_test.exs` (e2e: 182 at entry and every
`announce` s with the annex's XML, announcements stop when an agent answers,
`announcement/3` figures, `estimate_seconds/1`).

To check during the lot: that Linphone and Trix accept a `182` whose body is
not SDP, and that Trix can read it.

### A11 — `Queue.SBB.queue()`

**Done.** The block is `Kelix.Mod.Queue.SBB.Queue` (`use SIP.SBB`, namespace
`:queue`), the states of `acd.exs` from the forward to the agent's ACK, with the
end-of-call outcomes answered by the block itself (404/480/503/500). `acd.exs` is
rewritten on it and passes the A6 tests unchanged.
- A second reference script, `queue-with-auth.exs`: `acd.exs` with the
  `authenticate_caller` state of `direct-call-with-auth.exs` in front of it —
  `AuthDb.SBB.authenticate()` challenges and decides, the script only maps each
  outcome (`authenticated` → the queue, `refused`/`timeout`/`cancelled` → the
  final response the auth block's contract names). The queue is still the
  Request-URI's user part on the ACD domain, and an unknown queue is still a
  404 (`{:error, :unknown_queue}` from `Kelix.Mod.Queue.peer/2`), whether or not
  the caller authenticated.
- The challenged realm is chosen the way the other reference scripts let a
  deployment choose it: a `@realm` attribute at the top of the script — `nil`
  challenges on the served domain (the default), `:from_domain` on the caller's
  own realm (as `subscribe-agent.exs` does), or an explicit domain string —
  passed as `AuthDb.SBB.authenticate(realm: @realm)` (as `call-captioning.exs`
  does with its `@realm`).
- Packaging: `queue-with-auth.exs` travels with `kelixip-mod-queue`, next to
  `acd*.exs` and `*-agent.exs`, and is marked `%config(noreplace)` so an edited
  script survives an upgrade (the packaged one lands as `.rpmnew`): add the
  `queue*.exs` glob to the mod-queue `%files` in `packaging/rpm/kelixip.spec`
  (next to the `acd*.exs` line), exclude it from the core in
  `packaging/build-deb.sh`, add it to the `build_module kelixip-mod-queue`
  script globs, and list it in the deb module's `DEBIAN/conffiles` — dpkg keeps
  conffiles on upgrade the way the RPM's `%config(noreplace)` does.

Proves: `acd.exs` passes the tests of A6, A8 and A10 unchanged.
→ `queue_acd_script_test.exs` green on the rewritten `acd.exs`, unchanged.

Proves for `queue-with-auth.exs`, end to end on a kelixip node under test (on
the model of `queue_acd_script_test.exs` and `direct_call_auth_script_test.exs`):
a challenged caller is queued under the identity the digest proved; a caller
with no credentials gets the challenge again up to the block's attempts, then
the instance ends; an unknown queue is a 404 before and after authentication;
the challenge names the realm the script's `@realm` chose.
→ `queue_with_auth_script_test.exs`: 407 on the served domain (`@realm nil`),
queued and bridged with credentials, 404 on an unknown queue after auth.

### A12 — documentation and release

- `docs/kelixip/modules/queue.md`, on the model of `mcu.md`; the modules README.
- `B2BUA.md`: the provider section names the real module.
- `DESIGN-ACD.md` rewritten to describe what was built; this plan closed.
- Packaging: `kelixip-mod-queue` (RPM and deb), `[module.queue]` in the shipped
  `config.toml`, the state file's directory entry.
- Version 1.10.0, every place listed in `CLAUDE.md` ("Changing the version");
  `docs/releases/RELEASE-1.10.0.md`.

### A13 — media relay through a media server, WebRTC ladder per member

The queue block relays media through a media server and presumes WebRTC on the
agent, falling back to plain SIP on a 488 — the `webrtc-gw.exs` behaviour — and
each member declares whether its device does WebRTC at all.

- Framework ([DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md) §5.8): a provider
  target's attempt options carry `webrtc: boolean`; `false` clamps the peer's
  `_if_supported` ladder to its bottom rung for that attempt only
  (`SIP.B2bua.Profile.attempt_ladder/2`), the first target included (the offer
  built before the provider was asked is rebuilt at the attempt's own top).
  The base profile stays on the peer; each target is clamped by its own flag.
- Member: a `webrtc` flag, `true` by default, parsed, updated, persisted and
  shown like `autologin`; the queue server stamps it on every attempt's options.
- Block: `Queue.SBB.queue(media: {:mediaserver, …}, profile: :webrtc_if_supported)`;
  the block connects the media plane itself when the host has not, answers 503
  when there is none, maps the forward failures (503 no plane / 488
  offer / 500 ours), and releases what it connected on every exit that does not
  hand a live call over (`cleanup/1`).

Proves: `b2bua_attempt_webrtc_test.exs` (framework: clamp on first and later
targets, flag inert on a signalling relay, `_required` outranks, garbage read
as absent), `queue_webrtc_relay_test.exs` (end to end: `webrtc: false` offered
RTP/AVP straight away; default member walked SAVPF → AVPF → AVP on 488s the
caller never sees; the three refusals), `queue_test.exs` and
`queue_distribution_test.exs` (flag parsed, persisted, stamped).

### Outside this repository

The kelescope live view reads `subscribe_queues/2`. It is planned in kelescope
once A7 is merged.

## 4. Open points

| # | Point | Blocks |
|---|---|---|
| 1 | what counts as "did not answer" | — decided in A9: the ring timeout only |
| 2 | an operator pausing a member | — |

**1. "Did not answer" — decided (A9):** the ring timeout only. A `486` or a
`603` is an answer, and does not pause.

**2. Operator pause.** The design has `member unpause` only: an agent pauses
itself through presence, and the queue pauses it through `autopause`. An
operator who wants to pause a member has no command. Proposed: none in 1.10.0.
