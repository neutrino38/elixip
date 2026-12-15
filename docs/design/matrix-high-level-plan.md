# matrix-high-level-plan.md — Matrix interop via an HTTPS/JSON client

**Status (2026-12): not started — this is a high-level plan, deliberately much
shorter than [XMPP.md](XMPP.md).** It condenses the conclusions of the
Matrix-vs-XMPP study and the call-interop analysis into one page of direction:
**what** we interop with, **how** (client-side, HTTPS/JSON), **what the calls
look like** (WebRTC client to SFU), and **what is explicitly out of scope**.

The server-side, convergent XMPP track stays as designed in
[XMPP.md](XMPP.md); this document is the *other* track — reaching Matrix
networks (Tchap above all) from the web client.

## 1. Why Matrix (the condensed study)

- **Momentum is on Matrix**: 115M+ addressable users on the public federation
  (matrix.org, mid-2025), ~100k homeservers, linear growth for 6 years.
- **Institutional adoption**: 25+ countries in the public sector. France made
  **Tchap mandatory for all state agents since 2025-09-01** (circular of
  2025-07-25, 600k+ users); Germany (Bundeswehr/BwMessenger, BundesMessenger,
  TI-Messenger); DINUM; France is a Silver member of the Matrix.org
  Foundation (2025-10). Matrix 2.0 shipped 2024-10.
- **XMPP is not dead but is a niche**: enterprise UC (Cisco Jabber, Zoom chat,
  Jitsi), IoT, lightweight self-hosting (ejabberd/Prosody/MongooseIM, BEAM-side
  libs from ProcessOne). Consumer XMPP is gone. It remains the cheaper fit for
  a SIP-side convergent server — hence [XMPP.md](XMPP.md) — but not where the
  market is moving.
- **Decision**: interop with Matrix networks is done **client-side**, from the
  WebRTC web client (Trix). No server-side bridge is built for now.

## 2. Hard constraints found (do not rediscover them)

| Constraint | Consequence |
|---|---|
| Tchap federation is **closed** (DINUM allowlist, one server per ministry; trust levels green/orange/red announced but not live) | Test on the **public federation**; production against Tchap needs an allowlist entry (tchap@beta.gouv.fr) or accounts on an authorized Tchap instance |
| Tchap login is SSO-first (ProConnect/AgentConnect via MAS, OAuth2/OIDC); bots need a dedicated Tchap password, login by mxId | Account provisioning is an onboarding flow, not a pure API call |
| E2EE on by default for DMs, rooms to be enabled explicitly; call media keys via MLS/SFrame | POC in **unencrypted rooms** first; E2EE is its own phase (§5 M4) |
| Since 2025-08, the MatrixRTC authorization service restricts SFU room creation to **trusted homeservers** | matrix.org's own LiveKit SFU works for matrix.org accounts; small self-hosted servers may not get SFU access |
| Spec churn (Matrix 2.0, sliding sync, MSC4143 moving) | **Pin one spec version** (e.g. v1.11/v1.12) in the client code and tests |
| Homeserver never carries media | A pure HTTPS/JSON component can never do voice/video — see §4 |

## 3. Architecture: a Matrix client in Trix, not a bridge in kelixip

```
Trix (dual-stack web client)
  ├─ SIP over WSS ──▶ kelixip ──▶ SIP world            (unchanged)
  └─ Matrix, HTTPS/JSON (Client-Server API v3, matrix-js-sdk)
       ├─ login, /sync, send/receive, media upload  ──▶ homeserver (Synapse/MAS)
       ├─ call signaling: m.call.member (MSC4143),
       │   GET /rtc/transports, POST jwt-service ──▶ JWT for the SFU
       └─ WebRTC (RTCPeerConnection, SRTP) ──▶ LiveKit SFU ◀── Element/Tchap clients
```

- **kelixip is not modified**: no `apps/matrix`, no appservice, no Silo relay on
  this path. The Silo/convergent design of [XMPP.md](XMPP.md) is untouched.
- **Chat**: the whole interop is the Client-Server API over HTTPS/JSON —
  `POST /login`, long-poll `GET /sync`, `PUT /rooms/{id}/send/...`, media via
  `POST /_matrix/media/v3/upload`. Nothing XML, nothing streaming.
- **Calls**: signaling is JSON only (`m.call.member` state, `/rtc/transports`,
  JWT from the homeserver's `livekit_service_url`). The **media goes directly
  from Trix to the LiveKit SFU over WebRTC** — Trix is already a WebRTC endpoint
  (same `getUserMedia`, one more `RTCPeerConnection`), so joining a MatrixRTC
  session costs no new media stack. Medooze is **not** on this path.

## 4. Explicitly out of scope (for now)

- No Matrix **homeserver** implementation, no s2s by us (state resolution +
  signed federation is out of reach and pointless here).
- No server-side **appservice bridge** (the pattern that would let pure-SIP
  clients reach Matrix). *The pure-SIP interop case is declined for now.*
- No SIP↔Matrix **media bridging** (Medooze as a headless WebRTC participant in
  the SFU). Only needed if a non-WebRTC party joins a MatrixRTC call.
- No BOSH, no SASL/SASLprep equivalents, no full MSC coverage — pin the spec
  version and implement what Trix needs.

## 5. Phases (high level)

| Phase | Delivers | Proves itself |
|---|---|---|
| **M1 — API rehearsal** | two test accounts on the public federation (matrix.org + one small server from servers.joinmatrix.org, to exercise real s2s); scripts driving login/`/sync`/send/media | the exact HTTPS/JSON calls Trix will make, validated outside the browser |
| **M2 — Trix dual-stack chat** | matrix-js-sdk embedded in Trix: login, sync loop, DM + rooms, attachments | a Trix user chats with a Matrix user while keeping SIP chat untouched |
| **M3 — calls** | `/rtc/transports` + JWT flow + `RTCPeerConnection` to LiveKit; Trix joins an Element Call session in an **unencrypted** test room | audio/video between Trix and an Element client in a MatrixRTC session |
| **M4 — E2EE** | chat: SDK crypto (Rust/WASM) with device verification; calls: MLS/SFrame media keys | Trix reads/writes in encrypted rooms; joins encrypted calls. The heavy phase |
| **M5 — (later, optional)** | server-side appservice in kelixip for pure-SIP clients | only if the SIP↔Matrix case is ever reopened |

## 6. Where to test

- **Accounts**: matrix.org (its LiveKit SFU works for its users — good for M3),
  plus one small public server (servers.joinmatrix.org) to test federation.
- **Rooms**: create **own test rooms** for bots/scripts (never spam public
  rooms). French-speaking communities for manual smoke tests:
  `#bienvenue:matrix.org`, `#espace-francophone:matrix.org`,
  directory `matrixrooms.info` (`language:FR`); `#matrix:matrix.org` for the
  main community.
- **CI**: local **Synapse + matrix-rtc (LiveKit JWT service)** in docker — full
  control, no dependency on a third-party SFU; add a second local homeserver
  to test federation in CI.
- **Existing interop example**: the matrix-bifrost XMPP bridge (status on
  status.matrix.org) shows XMPP↔Matrix already served by bridges — usable as a
  test vector without writing a bridge. (The official Libera IRC bridge on
  matrix.org is sunset.)
- **Tchap itself is unreachable** without a DINUM allowlist entry: everything
  validated on the public federation must be re-validated on an authorized
  Tchap instance when/if access is granted.

## 7. Invariants

1. The homeserver never carries media: signaling is JSON, media is WebRTC to
   the SFU. Any design that routes media through kelixip or the homeserver is
   wrong by construction.
2. kelixip core stays untouched on this track: the Matrix client lives in Trix.
   The moment a server-side piece is needed, it goes through the appservice
   pattern (M5), never through a half-client in the server.
3. Pin the Matrix spec version; do not chase MSCs.
4. POC before promises: unencrypted rooms on public federation first, Tchap
   (allowlist + ProConnect + E2EE) only after M1–M3 are green.
