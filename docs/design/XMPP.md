# XMPP.md — XMPP as a first-class protocol of kelixip

**Status (2026-10-24): not started — this is the build order, not an as-built
design.** The ambition is on the roadmap (README.md, *kelixip 2.0*: "XMPP support
as first class citizen"); this document is how it gets there, phase by phase,
what each phase delivers, and what proves it. The open questions of the first
draft were answered in review on 2026-11-04 and are recorded as decisions in
§6 — the headline: **presence and chat become a convergent SIP/XMPP server,
not a second, XMPP-only server.**

**Update (2026-12-12): s2s federation is now a designed phase (X11, §4), with
named open federations as test targets. It stays after v1.**

The as-built reference for everything kelixip already does is
[DESIGN-KELIXIP.md](DESIGN-KELIXIP.md); the SIP stack it sits next to is
[DESIGN-SIPSTACK.md](DESIGN-SIPSTACK.md). XMPP does not replace any of it —
a node serves both protocols, on separate listeners, over the same domains.

## 1. Scope

**v1 is client-to-server (c2s) XMPP only**: a client opens a stream to the
node, negotiates STARTTLS, authenticates with SASL, binds a resource, and
exchanges stanzas (`<message/>`, `<presence/>`, `<iq/>`) that the node routes
to the same functions its SIP side already has — a **convergent** Silo and
presence server (one store, two protocol fronts, §6), plus an XMPP-specific
roster store.

| In v1 | Why it is the floor |
|---|---|
| an XMPP library app: incremental XML parser, stanza model, JID, stream state machine | everything else sits on it; XMPP streams are long-lived, so a DOM parser is wrong by construction |
| TCP listener (5222) with STARTTLS upgrade, and WebSocket listeners (RFC 7395, plain + TLS) | the two transports every real client uses; WS reuses the WSS framing pattern |
| SASL: PLAIN, SCRAM-SHA-1, SCRAM-SHA-256, verified against the same credential store as SIP | a second auth mechanism, not a second store — `auth_db` learns an XMPP entry point |
| resource binding + session registry (full JID → stream pid) | the XMPP equivalent of the registrar's location service |
| `[[listen]] proto = "xmpp" | "xmpp-ws" | "xmpps" | "xmpp-wss"` in config.toml | the listener supervisor already dispatches per proto; XMPP joins the table |
| `[[domain.xmpp]]` blocks in domains.toml + an XMPP dispatch path in the router layer | domain match on the stream's `to`, then stanza type → function, hot-reloadable like the rest |
| `<message type="chat">` and `<presence/>` delivered through the **convergent** Silo / presence server | one store per function, shared by both protocols from day one — that is what "first class" buys users (§6) |
| roster (`jabber:iq:roster`) in a new `xmpp` module | XMPP's buddy list is not the SIP location service; it gets its own store |
| metrics, security incidents, session listing in `kelictl status`/`monitor` | an unobservable protocol is an unoperable one; the incident struct is already protocol-neutral (`proto` is a string, "a stanza name tomorrow" — [fail2ban-plan.md](fail2ban-plan.md) §3) |
| mockup transport + canned peers, mirroring `SIP.Test.*` | the condition for testing any of this without a node |

| Out of v1 | Where it re-enters |
|---|---|
| server-to-server federation (port 5269, SASL EXTERNAL / dialback, SRV `_xmpp-server`) | **no s2s in v1** (§6 decision 1) — but now **designed as phase X11** (§4, added 2026-12-12): outbound transport + selector, the XMPP analog of `SIP.Transport.Selector`; open test federations listed in X11 |
| Jingle (XEP-0166/0167) — XMPP call signaling | the MCU module is SIP-framed today; a Jingle↔SIP bridge is its own design |
| an FSL host for XMPP scenarios (`Xmpp.FSL.Host`, XMPP verbs in `SIP.Scenario`-style facades) | FSL is SIP-bound via `SIP.FSL.Host`; v1 dispatches to modules directly, scripts come later (X12) |
| MUC (XEP-0045) as an XMPP-native room | the `mcu` module owns conferencing; XMPP MUC is a mapping question, not a new mixer |
| XEP-0198 stream management (resume after a dropped TCP connection) | the stream process is built to be resumable; the resume handshake is additive |
| SASLprep / full internationalized localparts | decided 2026-11-04: out of v1 (§6); v1 case-folds the domainpart only, like the node does for SIP realms |
| XMPP-over-HTTP (BOSH, XEP-0124/0206) | a reverse proxy usually terminates it; revisit if a client demands it |

## 2. The starting point

What exists today, as found on 2026-10-24.

| Piece | State |
|---|---|
| `Kelix.Listener.Supervisor` | one child per `[[listen]]`, proto dispatched in `child_spec_for/1` over `:udp/:tcp/:tls/:wss`; `listener_module/1` maps the last three to `SIP.Transport.*Listener`; per-listener `cert`/`key` for tls/wss; listeners start last, and a bind failure aborts the boot with the reason on stderr |
| `Kelix.Config` | `@protos %{"udp" => :udp, "tcp" => :tcp, "tls" => :tls, "wss" => :wss}` (config.ex:163); `parse_listener/1` refuses unknown keys and unknown protos; `listener_certs/2` requires cert+key exactly for tls/wss |
| `SIP.Transport.WSS` + `WSSListener` | WebSocket frames are message-delimited, so no Depack; `Socket.Web.active/2` spawns a reader process delivering `{:web, ws, data}`, monitored by the connection GenServer so a silent disconnect stops it — the exact pattern RFC 7395 XMPP-over-WebSocket needs (each stanza is one WS message) |
| `SIP.Transport.TCPListener` / `TLSListener` | bind + accept + one transport process per connection under a DynamicSupervisor; per-listener certfile/keyfile opts |
| `Kelix.Router` | stateless resolve: domain → function (`@method_function`) → script; registered in `SIP.Session.ConfigRegistry` for every SIP function; quota + spawn layered by the callbacks into `Kelix.InstancePool` |
| `Kelix.Domains` | `@domain_keys ~w(name aliases max_calls registrar presence call chat options)` (domains.ex:554) — no `xmpp`; hot atomic swap on reload |
| `Kelix.Mod.Silo` | stores a chat body verbatim until delivery, keyed by AOR; shared SQL storage is its design's day-one property (DESIGN-CHAT.md, *horizontal scale*); becomes the chat half of the convergent server (X7) |
| `Kelix.Mod.Presence` | subscription layer + composite state; SIP-framed today (`Event` packages); becomes the presence half of the convergent server (X7) — a protocol-neutral core with a SIP front and an XMPP front, not a rewrite |
| `Kelix.Mod.AuthDb` | credential lookup + the MyXQL/Postgrex opening logic in `Kelix.Mod.AuthDb.Pool`; SIP digest verification is one path — SASL verification is another path over the same rows |
| `Elixip.Security.report/1` | one entry point, protocol-neutral `%Incident{proto: string, method: string}`; the sink convention is `Application.get_env(:elixip2, :security_sink)` — an XMPP front raises the same incidents, no new plumbing |
| `Kelix.ModuleSupervisor` / `ModuleRegistry` | module_dir on the code path, `[module.<name>]` blocks, embedded-mode rule: every beam sharing the module's namespace prefix loads and reloads together |
| `SIP.Test.Transport.Mockup` + `SIP.Test.Peer`/`Peers.*` | the mockup/peer/probe trio the XMPP test side clones |
| packaging | one package per module (`packaging/rpm/kelixip.spec` is the core; module specs follow it), `/etc/kelixip` shipped defaults in `packaging/config/` |

## 3. Where the XMPP code lives

**A new umbrella app, `apps/xmpp` (OTP app `:xmpp`, modules under `Xmpp.*`),
depending on nothing SIP — mirroring how `:elixip2` is the SIP library.**
`apps/kelixip` gains a dependency on it; `apps/kelix_modules` gets the `xmpp`
module. The names stay out of the `SIP.` namespace on purpose: the library's
protocol-neutral namespaces are the `Elixip.*` precedent (`Elixip.ScenarioUAS`,
`Elixip.Security`) — an XMPP front must not live under a SIP prefix
([fail2ban-plan.md](fail2ban-plan.md) §3 says the same about incidents).

```
apps/xmpp/lib/
├── xml/            # Xmpp.XML — incremental parser (streaming, bounded)
├── stanza.ex       # Xmpp.Stanza — message/presence/iq + one reading of a stanza
├── jid.ex          # Xmpp.Jid — the ONE place a JID is parsed (local@domain/resource)
├── transport/      # Xmpp.Transport.TCP(+Listener), .WS(+WSListener), Selector (s2s, later)
├── sasl.ex         # Xmpp.SASL — PLAIN / SCRAM-SHA-1 / SCRAM-SHA-256 mechanisms
├── stream.ex       # Xmpp.Stream — the per-connection stream state machine
└── test/           # mockup transport + canned peers (compiled in :test only)
```

The alternative — putting it in `apps/elixip2/lib/` — was rejected:
`elixip2` is the SIP stack, and "the SIP stack" is what its name says; XMPP
code in it would recreate the coupling the umbrella split exists to avoid.
The second alternative — inside `apps/kelixip` — was rejected for the same
reason the modules are outside the release: the core must stay protocol-function-free,
and a library the test tooling can also drive belongs next to `:elixip2`, not in
the server.

## 4. Phases

### X1 — the XML layer and the stanza model

`Xmpp.XML`: an **incremental** parser. An XMPP stream is one long-lived XML
document; parsing it as a DOM means buffering the whole session. The parser
is fed chunks, emits complete stanzas, and enforces limits as it goes:
max stanza size, max stream depth, max queued stanzas — an XML bomb or a
peer that never closes a tag is a security incident, not an exception
(`Elixip.Security.report/1`, `proto: "xmpp"`).

`Xmpp.Stanza` + `Xmpp.Jid`: the message-layer discipline of SIP applied to
XMPP — **one reading in one place**. `Xmpp.Jid.parse/1` is the only function
that turns `local@domain/resource` into parts; nothing downstream re-splits
a JID string. Same rule as `SIP.Uri`'s `params`/`hparams`: a `to` attribute
and a `from` attribute are the same type, but a bare JID vs. a full JID vs. a
domainpart are three readings, each tolerant, living in `Xmpp.Jid` only.

*Proves itself:* unit tests on malformed XML, oversized stanzas, deep nesting,
unicode, and JIDs with no localpart / no resource / escaped characters.

### X2 — transports

- `Xmpp.Transport.TCP` + `TCPListener`: the 5222 shape — accept, one process
  per connection under a DynamicSupervisor, STARTTLS upgrade mid-stream
  (the listener's per-listener cert/key opts, like tls/wss today).
- `Xmpp.Transport.WS` + `WSListener` (RFC 7395): `<stream:stream>` open/close
  and each stanza travel as individual WebSocket **text** messages — no
  depack, and the `Socket.Web.active/2` reader-process pattern of
  `SIP.Transport.WSS` carries over verbatim, including the monitor that
  stops the stream on a silent disconnect.
- No outbound selector in v1 (c2s only: the server writes on the connection
  the client opened). The `Selector` slot is designed now, built with s2s.

*Proves itself:* mockup transport + a canned client peer driving
open → features → starttls → sasl → bind → stanza round-trip.

### X3 — the stream state machine

`Xmpp.Stream`, one GenServer per connection, states:
`wait_open → features → (starttls) → wait_open → sasl → bind → established → closed`.
It owns the stream id, the negotiated features, the bound resource, the
inbound stanza queue and the outbound path, and it answers `<stream:error>`
with the right conditions (`not-authorized`, `invalid-namespace`,
`host-unknown`… — `host-unknown` is the 404 of XMPP, raised when the stream's
`to` matches no domain). Whitespace keepalive (and XEP-0198 acks when that
phase lands) live here.

*Proves itself:* state-machine tests per transition, including a client that
skips STARTTLS on a listener that requires it, and a stream opened to an
unknown domain.

### X4 — SASL

`Xmpp.SASL`: mechanism negotiation from the stream features, PLAIN
(base64 `authzid\0authcid\0passwd`) and SCRAM-SHA-1/256 (client-first /
server-first / client-final, with the server nonce minted like the SIP
stateless nonce and the proof verified against the credential store).
**Whether** a credential is valid is not SASL's business — the same split as
DESIGN-AUTH.md: `Xmpp.SASL` proves the mechanism, the `auth_db` module proves
the identity, through a new facade (e.g. `Kelix.Mod.AuthDb.verify_sasl/2`).
A failed authentication raises a security incident (the fail2ban line shape
is already pinned by `fail2ban_filter_test.exs`).

*Proves itself:* each mechanism against a mock credential store; replay of a
SCRAM proof; wrong-password incident emitted with `proto: "xmpp"`.

### X5 — listeners in config.toml

`@protos` gains `"xmpp" => :xmpp, "xmpp-ws" => :xmpp_ws, "xmpps" => :xmpps, "xmpp-wss" => :xmpp_wss`;
`listener_certs/2` requires cert+key for the `xmpps`/`xmpp-wss` pair exactly
as for tls/wss; `Kelix.Listener.Supervisor.child_spec_for/1` dispatches the
new protos to the `Xmpp.Transport.*Listener` modules. Same invariants as
SIP listeners: **started last**, after the XMPP router is registered; a bind
failure aborts the boot with the reason on stderr; one listener per
proto/addr/port, id `{proto, addr, port}` so `status/0` lists them unchanged.

```toml
[[listen]]
proto = "xmpp"        # 5222, STARTTLS offered
port  = 5222

#[[listen]]
#proto = "xmpp-wss"   # RFC 7395 over TLS
#port  = 5443
#cert  = "/etc/kelixip/tls/fullchain.pem"
#key   = "/etc/kelixip/tls/privkey.pem"
```

**Ports are the standards, decided 2026-11-04 (§6)**: c2s binds 5222, the SIP
side binds 5060, so XMPP binds its IANA port — clients find the node by SRV
(`_xmpp-client._tcp`) without a config hint. 5269 stays unbound until the s2s
phase (X11); the WS listeners take the ports the deployment chooses (5443
sketched), usually the reverse proxy's.

*Proves itself:* boot with each proto, port-busy aborts with the stderr line,
`kelictl status` lists the XMPP listeners next to the SIP ones.

### X6 — domains and dispatch

`Kelix.Domains`: `xmpp` joins `@domain_keys`; a `[[domain.xmpp]]` block
enables the function on that domain (hot-reloadable, same atomic swap).

```
[[domain]]
name = "example.com"

  [domain.xmpp]
  enabled = true
  # stanza routing: message → silo, presence → presence module, roster → xmpp module
```

`Kelix.XmppRouter` (the XMPP sibling of `Kelix.Router`, registered before the
listeners, stateless): stream `to` → domain index (`name`/`aliases`, same as
R-URI host) → `[[domain.xmpp]]` enabled? → stanza dispatch. The stanza layer
has no dialog, so the resolve is per-stanza, not per-dialog: `<message>` →
chat function, `<presence>` → presence function, `<iq>` namespace → roster /
version / ping (XEP-0199, answered by the core, like `Kelix.Options` answers
OPTIONS). Quota: per-domain `max_calls` is reused as max XMPP sessions — the
`Kelix.InstancePool` accounting keyed by domain, with one slot per bound
stream.

*Proves itself:* stream to an unknown domain gets `host-unknown`; a domain
without `[[domain.xmpp]]` refuses the stream; a stanza on a disabled function
gets the XMPP refusal (`<iq type="error">` with `service-unavailable`,
`<presence>` dropped with `undefined-condition` per RFC 6121).

### X7 — convergence: one presence server, one Silo, two protocol fronts

The phase that makes XMPP "first class" rather than decorative, and the one
the 2026-11-04 review turned into a decision (§6): **the presence server and
the Silo are modified to become a convergent SIP/XMPP server — XMPP is a
front over the same stores, not a second server.**

The shape: each of the two modules gets a **protocol-neutral core** (the
composite presence state; the offline message queue, both keyed by the bare
JID = the AOR) with the existing SIP front and a new XMPP front:

- `<message type="chat">` → the Silo's queue, exactly as a SIP MESSAGE lands
  today. A SIP user and an XMPP user on the same domain share one offline
  queue. Delivery fans out to **every live binding of the AOR**, whatever the
  protocol: XMPP resources through the `xmpp` module's session registry
  (X8), SIP contacts through the registrar, as today.
- `<presence/>` → the presence module's composite state: XMPP presence is a
  publish/subscribe without the SIP dialog machinery, so the XMPP front
  maps stanzas onto the same state the `Event`-package front produces —
  a watcher sees one composite, not two.
- `jabber:iq:roster` get/set → the `xmpp` module's roster store (SQL via
  `Kelix.DB.Pool` — the Silo already justified extracting the pool from
  `auth_db`). The roster is XMPP-specific: it stays out of the convergent
  core.

The convergence rule for the code: the core speaks in AORs and states, never
in SIP headers or XML — the same "one reading in one place" discipline as the
message layer, one level up. The SIP front keeps working untouched; that is
how the change is proven safe.

*Proves itself:* a message sent from an XMPP client to an offline SIP user is
flushed on the user's next REGISTER, and vice versa; a `<presence/>` from an
XMPP client changes the composite state a SIP SUBSCRIBE watcher sees — the
interop tests are the point of the phase.

### X8 — the `xmpp` module

**Module granularity, decided 2026-11-04 (§6): one module per function with a
convergent core, not one module per protocol.** Presence and chat therefore
stay in the `presence` and `silo` modules (made convergent in X7); they do
**not** move into the XMPP module.

`Kelix.Mod.Xmpp` in `apps/kelix_modules` owns only what is XMPP-specific: the
session registry (bare JID → list of `{resource, stream pid, priority}`), the
roster store, and the control surface (`describe_control/0` — sessions list,
kick resource, roster CRUD) declared **once**, derived into REST and `kelictl`
by the existing machinery. It is the module whose absence makes a domain's `[[domain.xmpp]]`
worthless, so boot warns when the function is enabled without the module —
the same warning §7 of DESIGN-KELIXIP.md already has for SIP functions.
Embedded-mode rule applies: its beams load and reload together.

*Proves itself:* two resources of one user both receive a chat; `kelictl xmpp
sessions` lists them; `kelixip-mod-xmpp` installs into module_dir.

### X9 — observability

- **Metrics**: `xmpp_streams_open`, stanzas in/out by `type` and domain,
SASL failures — labelled like the SIP ones, on the same `/metrics`.
- **Security incidents**: auth failure, oversized stanza, stream error,
too many streams from one IP — all through `Elixip.Security.report/1` with
`proto: "xmpp"`, all landing in the fail2ban log line shape.
- **Sessions in `kelictl status` / `monitor`**: one row per bound stream
  (user, resource, domain, peer addr, opened-at, stanza count).
- **Journals redact content**: a `<message>` body is never recorded — the
  same GDPR rule the SIP journal applies to MESSAGE (`redacted: true`).

### X10 — testing infrastructure

`Xmpp.Test.Transport.Mockup` (in-process fake transport), `Xmpp.Test.Peer` +
canned peers (`Passive`, `Chatty`, `AuthFailing`…) and a probe, cloning the
`SIP.Test.*` trio, so every phase above is testable without a node. The XML
parser gets its own adversarial suite (X1).

### X11 — s2s federation (designed 2026-12-12; built after v1)

Goal: kelixip joins the **open XMPP federation** as a server — inbound and
outbound s2s on 5269 — so `user@kelixip-domain` exchanges stanzas with
`user@any-federated-domain`.

- `Xmpp.Transport.S2S` + `S2SListener` on 5269 (STARTTLS mandatory, per-domain
  cert, exactly like the c2s listeners), plus the outbound
  `Xmpp.Transport.Selector`: SRV lookup `_xmpp-server._tcp.<domain>` → A/AAAA
  fallback on 5269, one pooled connection per remote domain, reusing the
  `SIP.Transport.Selector` shape.
- `Xmpp.Stream` gains an `s2s` role (`from` = local domain, `to` = remote
  domain); the router gains the federation path — bare-JID routing across
  domains, `host-unknown` / `remote-server-not-found` stream errors per
  RFC 6120.
- Auth model (locked in §6 decision 6): **SASL EXTERNAL with a CA-issued
  certificate whose SAN matches the XMPP domain (XEP-0178 / RFC 6125), DANE
  optional; dialback (XEP-0220) implemented but disabled by default**, enabled
  per remote domain only for legacy interop.
- Config: `[[listen]] proto = "xmpp-s2s"` port 5269 (cert required, like
  `xmpps`); `[[domain.xmpp]] federation = true` per domain — **default false**,
  a domain federates only when asked.
- DNS is a deployment requirement: `_xmpp-server._tcp.<domain>` SRV must
  exist for outbound, and for others to dial in. It cannot be faked with
  `/etc/hosts` (dialback is DNS-based) — lab tests need one real domain (a cheap
  one + Let's Encrypt + an SRV record is enough).
- Security / observability: per-remote-domain stream caps and rate limit,
  incidents through `Elixip.Security.report/1` with `proto: "xmpp-s2s"`,
  `xmpp_s2s_connections` metric, s2s rows in `kelictl status`.

**Open federations to test against.** The public XMPP federation is open by
default — the opposite of Tchap: any server advertising federation on
[list.jabber.at](https://list.jabber.at/) or
[providers.xmpp.net](https://providers.xmpp.net/) will accept s2s. Named targets:

| Target | Why |
|---|---|
| `jabber.org` (the XSF's own server) | reference server, SASL EXTERNAL + DANE-friendly |
| `conversations.im` | modern server, also runs the compliance tester below |
| `disroot.org` | community server, federation on |
| `chapril.org` (`xmpp.chapril.org`, public MUC `chapril@muc.chapril.org`) | **French** (April) — the natural first target for a French deployment |
| any `s2s: yes` server from list.jabber.at | breadth |

Tooling: [connect.xmpp.net](https://connect.xmpp.net/) (c2s/s2s/cert checks on
a domain), [xmpp.net](https://xmpp.net/) IM Observatory,
[compliance.conversations.im](https://compliance.conversations.im/add/),
[xepscore.org](https://xepscore.org); manual probe
`openssl s_client -connect <target>:5269 -starttls xmpp`.

*Proves itself:* with a test domain + SRV + cert, (a) an outbound XEP-0199
ping and a `<message>` to `someone@jabber.org` are delivered, (b) an inbound
message from a remote account reaches a local XMPP resource through the
convergent Silo (X7), (c) negative tests: a remote with a non-matching cert gets
its stream closed `not-authorized` (dialback disabled), an unknown remote
domain yields `host-unknown`, and the same probes pass against `chapril.org`
and `conversations.im`; finally `connect.xmpp.net` shows s2s green on the
kelixip domain.

### X12 — later phases (recorded, not designed here)

Jingle↔SIP bridging into the MCU, MUC (XEP-0045) as an XMPP-native room,
XEP-0198 resume, an `Xmpp.FSL.Host` so scenarios can script XMPP flows the way
they script SIP.

## 5. Invariants

1. **One reading of a JID in one place** (`Xmpp.Jid`), exactly as one reading
   of a SIP URI lives in `SIP.Uri` — callers layer policy, never re-parse.
2. **Stanza bodies are never logged** — the MESSAGE `redacted: true` rule,
   extended to XMPP from day one.
3. **XMPP listeners start last**, after the XMPP router is registered; a bind
   failure aborts the boot loudly (stderr included).
4. **Bad config aborts the boot** — unknown proto, missing cert for
   `xmpps`/`xmpp-wss`, unknown keys in `[[domain.xmpp]]` are all boot-time
   errors, never runtime 500s.
5. **The core names no module**: `[[domain.xmpp]]` without the `xmpp` module
   configured warns at boot; the XMPP stack in `:xmpp` knows nothing about
   `Kelix.Mod.*` (the `:fsl` ↔ `:elixip2` separation, enforced by compilation,
   is the model).
6. **A module's beams load and reload together** (embedded mode) — the rule
   the MCU module already proved necessary.
7. **Limits are enforced in the parser, not downstream**: max stanza size,
   depth, queue — with a security incident, not a crash.
8. **One stream process per connection under a DynamicSupervisor**, like the
   SIP transports; the supervisor, not the listener, owns the restarts.
9. **Domain reload is atomic for XMPP too** — a half-applied XMPP routing
   table is as unacceptable as a half-applied SIP one.
10. **Auth is the module's business, the mechanism is the library's** —
    `Xmpp.SASL` never sees a password row; `auth_db` never sees a SCRAM proof.
11. **Dialback is off by default**: SASL EXTERNAL with a domain-matching CA
    certificate is the only default s2s auth; dialback is a per-remote-domain
    exception (X11, decision 6).**

## 6. Decisions (answered in review, 2026-11-04)

The open questions of the first draft, with the answers now locked in:

1. **No s2s federation in v1** — it doubles the auth surface and needs the
   outbound selector. Designed as phase X11 (§4, added 2026-12-12); the
   trust model is decision 6 below.
2. **Convergent server, yes, from day one.** The presence server and the
   Silo are modified to serve SIP and XMPP over one store keyed by the bare
   JID = the AOR (X7). XMPP is a front, not a fork.
3. **Standard ports.** c2s binds 5222 — the SIP side binds 5060, so XMPP
   binds its IANA port and clients find the node by SRV without a config
   hint (X5). 5269 stays unbound until s2s lands.
4. **SASLprep: out of v1.** v1 case-folds the domainpart only, like the node
   does for SIP realms (already §1); full SASLprep for internationalized
   localparts remains a later library-dependency decision, not a phase.
5. **One module per function, convergent cores — not one module per
   protocol.** The presence server becomes convergent (decision 2), so
   presence and chat stay in the `presence`/`silo` modules; the `xmpp`
   module owns only what is XMPP-specific: sessions and roster (X8).
6. **Federation trust model (2026-12-12): SASL EXTERNAL with a CA-issued
   certificate whose SAN matches the XMPP domain (XEP-0178, RFC 6125), DANE
   optional; dialback (XEP-0220) is implemented but disabled by default**,
   enabled per remote domain only for legacy interop. Port 5269 binds only in
   X11, and federation is opt-in per domain (`[[domain.xmpp]] federation =
   true`).
