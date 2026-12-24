# DESIGN-KELIXIP.md — the kelixip application server

The as-built design of **kelixip**, the scriptable SIP application server:
supervision tree, configuration, dispatch, the loadable-module system, the
control layer, observability and packaging — plus the three modules shipped with
it (registrar, auth_db, mcu).

Kelixip is inspired by Kamailio and OpenSIPS, with one difference that decides
almost everything else: **its routing logic is an FSL scenario**, not a
configuration mini-language. It is built on the same stack and framework as the
test tool — [DESIGN-SIPSTACK.md](DESIGN-SIPSTACK.md),
[DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md),
[DESIGN-FSL.md](DESIGN-FSL.md) — and carries no SIP function of its own.

Operating the server — installing, configuring, the CLI and REST surfaces, the
module manuals — is [docs/kelixip/](../kelixip/README.md); building the
packages is [BUILD.md](../../BUILD.md).

---

## 1. The shape of the product

**The core ships no SIP function.** Everything a node does — accepting a
registration, placing a call, mixing a conference — comes from a script and from
loadable modules. A deployment that only runs an MCU loads no registrar, and its
release contains none.

That is not a preference, it is enforced by the build: the provided modules live
in a separate umbrella app (`apps/kelix_modules`) that `apps/kelixip` does **not**
depend on, so `mix release kelixip` cannot pull them in. They are installed as
`.beam` files into `server.module_dir` and loaded per configuration.

```
apps/elixip2      shared stack + FSL + media (library)
apps/elixipp      the test tool                     → escript
apps/kelixip      the server                        → OTP release + kelictl
apps/kelix_modules  registrar · auth_db · mcu       → .beam into module_dir
```

---

## 2. Supervision tree

`Kelix.Application` starts one root supervisor whose child order *is* the design:
registries and the resolver first, then stores, then the router, then the
listeners **last** — a listener must not accept before the router is ready to
route.

```
Kelix.Supervisor (:one_for_one)
├── Kelix.Config              parsed config.toml, read-only after boot
├── Registry.SIP.Transac · Registry.SIPTransport · Registry.SIPDialog
├── SIP.Resolver             DNS defaults
├── SIP.Session.ConfigRegistry   demoted to a primitive the Router configures
├── SIP.Auth.Secret · Kelix.NonceCache      stateless digest nonce (§6)
├── Kelix.ModuleSupervisor   one child per [module.<name>], from module_dir
├── Kelix.ScriptPreflight    validates every script named by domains.toml
├── Kelix.MediaPool          media-server pool, health check, failover
├── Kelix.ScriptRegistry     loaded scenario versions + refcounts
├── Kelix.Domains            hot-reloadable domains.toml (atomic swap)
├── Kelix.Router             stateless dispatch
├── Kelix.InstancePool       quota, instance accounting, drain
├── Kelix.Listener.Supervisor    one child per [[listen]] + a conn supervisor
├── Kelix.Control            the command layer, no transport of its own
├── Kelix.ControlAPI         REST frontal (Bandit/Plug), when enabled
└── Kelix.Metrics            telemetry → Prometheus, /metrics + /health
```

What the tool does imperatively, the server supervises. The stack registries,
started ad-hoc by `bootstrap_stack/0` in a one-shot run, become supervised
children; listeners, whose pids the tool discards, become restartable children
with their per-connection transports under a `DynamicSupervisor`.

**Graceful shutdown** reuses the FSL cooperative-stop contract exactly:
`{:scenario_ctl, :shutdown, :node_shutdown}` is broadcast to every instance, the
node waits for the drain with a deadline, kills the stragglers, then stops. This
is why a script is *required* to have an `on_shutdown` block, checked at load
time, and why the systemd unit's `TimeoutStopSec` sits just above the drain
deadline.

Instances are still `spawn_monitor`ed by `Kelix.InstancePool` rather than
supervised by a `DynamicSupervisor`. The monitor is what accounts for the quota
slot; a supervisor would add observability, and is the one item of this tree not
built.

---

## 3. Configuration

Two TOML files, deliberately split by lifetime:

| File | Holds | Reload |
|---|---|---|
| `config.toml` | node infrastructure: listeners, modules, media-server pool, control API, logging | restart |
| `domains.toml` | the served domains: enabled functions, scripts, dial plans, registrar bounds | **hot**, atomic |

`Kelix.Config` parses and validates the first at boot and pushes what belongs
there into the application env. Paths come from `KELIXIP_CONFIG` /
`KELIXIP_DOMAINS`, read in `runtime.exs`, defaulting to the FHS locations.

A bad or missing file **aborts the boot and says why on stderr** — a release
dying during boot flushes no Logger output, so journald would otherwise show
only "Runtime terminating".

`Kelix.Domains` owns the second and swaps versions atomically, so a reload never
exposes a half-applied routing table. `Kelix.DialPlan` compiles each domain's
rules once, at load, rather than interpreting them per request.

**Listeners.** A `[[listen]]` block names `proto`, `addr`, `port`, and optionally
`tag = "internal"`, `networks` and `advertise`; an unknown key is refused.
`Kelix.Config.apply_app_env/1` turns them into the stack's addressing keys
([DESIGN-SIPSTACK.md](DESIGN-SIPSTACK.md#310-addressing-ipv6-dual-stack-network-sides)):

| Key | Effect |
|---|---|
| `addr` | gives the listener its family. `0.0.0.0` / `::` = every interface of one family; absent = both families, `Kelix.Listener.Supervisor` starting one child per family the host can announce. A second `udp` block of an already bound family is ignored with a warning |
| `tag = "internal"` | the listener's subnets (auto-detected from its interface, or `networks`, which replaces the detection) join `:internal_networks` |
| `advertise` | the public face of `addr` behind a 1:1 NAT, into `:advertise_map`. Requires an explicit `addr` of the same family |

`[tls] verify` is `true` by default: the outbound TLS/WSS leg verifies the offered
chain and the next hop's DNS/IP identity. `ca` names an exclusive private CA;
without it Certifi is used. `verify = false` is an explicit, logged insecure
exception. SQL modules similarly default to `ssl_verify = true`, with a separate
`allow_insecure_db_connection` gate that never disables certificate verification.

---

## 4. Dispatch

`Kelix.Router` registers itself as the registration, call and presence processing
module in `SIP.Session.ConfigRegistry`, so every out-of-dialog request funnels
through one function:

```
1. domain    match the R-URI host (fallback: To host) against the index → 404
2. function  REGISTER→registrar, INVITE→calls, SUBSCRIBE|PUBLISH|MESSAGE→presence → 405 + Allow
3. script    registrar/presence: the function's script
             calls: the dial plan, first match on the R-URI user part → 404
4. quota     per-domain max_calls, then server max_calls → 503
5. spawn     an instance of that script version, with injected config overrides
```

The Router is otherwise **stateless**: it reads `Kelix.Domains` and
`Kelix.ScriptRegistry` and holds nothing.

**OPTIONS takes another door.** An out-of-dialog OPTIONS is answered before any
dialog exists, by `Kelix.Options`, inside the server transaction. Most of them are
liveness pings, and one process per ping is a leak. The order:

```
1. drain     the node drains → 503, whatever the domains declare
2. rule      Router.resolve_options/2 over [[domain.options]]:
               no domain, no rule, or sip:domain without a keepalive rule → 200 + Allow
               a user-part no rule matches → 404
               a rule's script → :dispatch
3. dialog    the framework opens a 32 s OPTIONS dialog, rearmed by each OPTIONS on it
4-5.         Router.dispatch/3 — quota (max_calls, like a call) and spawn, as above
```

The dialog is what a script serving an OPTIONS needs: the re-submission after a
407 keeps the Call-ID and From-tag and reaches the instance that challenged it,
and a relay to a registered UA is a B2BUA leg. The `default` rule never serves an
R-URI with no user-part, so a probe script cannot answer a load balancer's ping
480.

The rules are `[[domain.options]]` blocks: at most one `keepalive = true` (an
R-URI with no user-part), `pattern` rules on the user-part with the dial-plan
syntax, and a last `default = true`. A scripted OPTIONS instance counts in
`max_calls`, like a call; the keepalive the core answers creates none. Its sender
may be challenged (407). Relayed to a registered UA, the answer carries the UA's
`Allow`, `Accept`, `Accept-Encoding`, `Accept-Language`, `Supported` and
`Allow-Events` back — on the answer to an OPTIONS only. The reference scripts are
`options-keepalive.exs` (200 with `Kelix.Options.allow()`, then ends) and
`options-probe-ua.exs` (407, then 480 when unregistered, else relay; 408 when the
UA never answers).

Step 5 is what keeps scripts generic: the instance's context is seeded with the
domain (which becomes the auth realm), the resolved expiry bounds and the
selected media-pool handle, so a script never hardcodes the domain it serves.

**There is no global routing script.** Config-driven dispatch picks the script;
runtime-data routing — ported numbers, time of day — lives *in* that script, in
Elixir. Nothing to build, and that is the point of the design.

The factory that spawns instances is shared with the test tool.
`Elixip.ScenarioUAS` (single scenario, single domain) and `Kelix.Router`
(multi-domain, script per rule) play the same accept/reject/spawn/quota role, so
the machinery lives once in **`Kelix.InstancePool`**: quota accounting keyed by
domain, instance monitoring, exit counters, shutdown broadcast. Both call
`SIP.Scenario.Runner.spawn_uas_instance/2`.

---

## 5. Scripts

`Kelix.ScriptRegistry` loads each script as a **versioned module** and refcounts
the instances using it. A reload compiles the new version alongside the old: new
calls take the new one, calls in progress keep the one they started with, and the
old version is dropped when its refcount reaches zero. No call is ever
interrupted by a reload, and no reload waits for the longest call.

`Kelix.ScriptPreflight` is an `:ignore` child that validates every script
`domains.toml` names — it must compile, be a scenario, and declare
`on_shutdown` — and **aborts the boot** if one fails. A server that boots with a
broken script would answer 500 to real traffic; failing at boot is the honest
outcome.

---

## 6. Authentication

Digest with `qop=auth`, realm = the domain. The nonce is the framework's
stateless one ([DESIGN-SIPSTACK.md](DESIGN-SIPSTACK.md#6-authentication));
`Kelix.NonceCache` adds the one piece statelessness cannot give — the `nc`
counter for replay detection — as an ETS table with a TTL equal to the nonce's
max age.

Deciding **whether** to challenge and against which credential store is the
`auth_db` module's business, invoked from the script. Which realm, which identity
the digest is held to, which requests are challengeable at all, and which module
mints, validates and keys the nonce are [DESIGN-AUTH.md](DESIGN-AUTH.md).

---

## 7. The module system

A module is a stateful OTP service **plus** stateless facades a script calls. Like
a Kamailio module it plugs in three ways: **config** (its `[module.<name>]`
block), **REST** (`/modules/<name>/…`), **CLI** (`kelictl <name> <cmd>`).

`Kelix.Module` behaviour: `validate_config/1`, `child_spec/2`, `describe/0`,
optional `reload/2`, plus two optional control callbacks and two optional
reporting ones.

| Piece | Role |
|---|---|
| `Kelix.ModuleSupervisor` | puts `module_dir` on the code path, resolves, validates, registers, starts one child per configured block; an invalid block is logged and skipped |
| `Kelix.ModuleRegistry` | name → `{module, config}`, and facade resolution by **configured name** — the core names no module at compile time |
| `Kelix.Control.Registry` | the control surfaces modules declared, feeding both frontals |
| `Kelix.Module.safe_call/3` | a facade call that answers `{:error, :down}` / `{:error, :timeout}` instead of exiting the script |

**Control surfaces are declared once and derived twice.** A module's
`describe_control/0` returns its commands — name, args, REST
`{method(s), path_template}`, read/write flag, help, and optionally `status`,
`location`, `errors` — and both frontals build themselves from that: the REST
router mounts the routes, `kelictl` generates the sub-commands and their
`--help`. Execution goes to `handle_control/2`, which **never checks auth** —
that is enforced at the frontal boundary, keeping module logic pure. An argument
entry may also carry `values:` (a facade of the module naming the value
vocabulary, optionally depending on other arguments' bound values) — what the
shell completion offers for the bare positional token, e.g. the queues as
`slug@domain` for `kelictl queue show <TAB>`.

Path templates may carry `:param` segments, so a module exposes a resource tree
rather than flat verbs. Routes resolve **most-literal-first**, an ambiguous pair
is refused at *registration* time (the module keeps running, without its control
surface) rather than arbitrated per request, and arguments merge
**path < query < body** — a body key colliding with a path parameter is a `400`,
never a silent divergence between the URL and the effect.

> **A release runs the code server in embedded mode.** It never searches the code
> path: `Code.ensure_loaded?/1` answers `{:error, :embedded}` for anything not
> already loaded, and calling an undefined function triggers no implicit load.
> Loading a module installed after boot is therefore an explicit
> `:code.load_file/1` — which is what `kelictl module reload` does, so installing
> a new version of a module is an install plus a reload, never a restart.
>
> The rule bites one level deeper, which the MCU module found: a module of any
> size is spread over several beams, and in embedded mode the first call to a
> companion raises at boot inside `validate_config/1`, so the node never comes
> up. Resolution therefore loads **every beam sharing the module's namespace
> prefix**, from the directory the module's own beam came from, and reload
> refreshes them together — a package installs them together, and reloading only
> the named one would run new code against a stale companion.
>
> Consequence for scripts: a script calling a facade needs that module
> **configured**; the `[module.<name>]` block is what gets its code loaded and
> there is no lazy fallback. Boot warns when a domain enables a function whose
> same-named module is not loaded.

---

## 8. The provided modules

### 8.1 `registrar`

The location service. Per-domain binding store with `save`/`lookup`/`targets`,
built on the message layer's single reading of REGISTER lifetimes
([DESIGN-SIPSTACK.md](DESIGN-SIPSTACK.md) §2.3) and the framework's
`check_register/1` bounds. It handles `received`, flow and `Path`, so a NATed
registration is routable: a stored binding carries the flow (`tp_pid`), which is
what the transport Selector uses to reach a client it could never open a
connection to.

`save/2` answers `:registered` / `:unregistered` — a script must never re-derive
that from `expires == 0`. `targets/2` returns contacts in **q groups**, which is
how "these three in parallel, then that one" reaches the B2BUA forking layer
without the script computing anything.

Its `[module.registrar]` block lives in `domains.toml` rather than
`config.toml`: it is domain-tied and hot-reloadable.

### 8.2 `auth_db`

Credential lookup against MariaDB. It authenticates every initial request a
script challenges — REGISTER through its facade, INVITE, SUBSCRIBE, PUBLISH and
OPTIONS through the `authenticate` block — and stamps the identity it proved
([DESIGN-AUTH.md](DESIGN-AUTH.md)). Other backends (LDAP, HTTP, Diameter) are
not built ([kelixip_roadmap.md](kelixip_roadmap.md#a-replaceable-authentication-backend)).

### 8.3 `mcu` — conferencing

The largest module, and the one that exercises everything above: a reduced MCU
driving the Medooze media server over its own XML-RPC interface, with a scenario
per call, an adapter implementing `MediaServer.Behaviour` per leg, and a
node-scoped registry holding the conferences.

It has its own document — **[DESIGN-MCU.md](DESIGN-MCU.md)**.

Three things it proved about the module system, which is why it is worth naming
here: it is what found the embedded-mode companion-beam rule (§7), what drove
the nested-resource control surface (a conference is a resource tree, not a flat
verb list), and what the generic `status/0` and `poll_metrics/0` hooks were built
for.

## 9. Media pool

`Kelix.MediaPool` holds the configured media servers, round-robins across the
healthy ones, health-checks them and fails over. An operator can take one out of
rotation without restarting the node (`kelictl mediaserver`), which is what makes
a media-server upgrade a routine operation.

The pool hands a script its server through the injected context override (§4), so
a script never names one.

**Network profiles.** The health probe, every 30 s, also reads each server's
address profiles (`GetNetworkProfiles`); `status/0` exposes them per entry, and a
failed probe keeps what the previous one learned. `Kelix.MediaPool.checkout/2`
takes the profiles a call needs — one per leg, `{family, side}` — and round-robins
among the entries that are enabled, healthy **and** carry all of them; none
eligible is a 503, never a fallback to another profile. An entry whose profiles
are unknown is eligible only for calls that ask for none. The framework reaches the
pool through `:elixip2, :mediaserver_selector`, set to
`Kelix.Router.media_for_profiles/1`
([DESIGN-FRAMEWORK.md](DESIGN-FRAMEWORK.md#510-network-profiles)).

Once a media server is started with `--internal-ip`, its XML-RPC API listens on
the internal address only (IPv4 if it has both): the pool `url` must name it.

**`[mediaserver] video_bitrate` is a section key, not a pool key.** It says what a
video leg is encoded at, and it caps the `b=AS:` this node answers with. Both media
paths read that one node value: the point-to-point adapter through
`:elixip2/MediaServer.Mendooze[:video_bandwidth_kbps]`, conferences as the default of
the `mcu` module's `video_bitrate`. A conference may still state its own, and a
`conference.create` argument overrides that.

Per media server would be the wrong granularity: the pool hands out a server per
call, so a per-entry bitrate would make picture quality depend on which MCU the
round-robin landed on.

---

## 10. Control layer

**Parity by construction: one command layer, two frontals.**

`Kelix.Control` implements every verb — `status`, `monitor`, `registrations`,
`unregister`, `shutdown_scenario`, `reload_script`, `reload_domains`,
`module_reload`, `mediaserver_toggle`, `set_log_level`, `graceful_shutdown`,
`domains`/`domain`, `mediaservers`/`mediaserver` — plus `module_command/3`
routing into a module's `handle_control/2`.

- **`kelictl`** is `Kelix.Control.CLI` plus a release overlay driven by
  `kelixip rpc`. Dispatch is local when the target is this node (so the CLI is
  testable without distribution) and `:rpc.call` otherwise.
- **REST** is a `Plug.Router` on Bandit, one route per verb plus the
  module-contributed ones, each a thin translation onto the same `Kelix.Control`
  function. Authentication is a boundary plug: `token` (Bearer, constant-time
  compare), `mtls` (verified peer certificate, no anonymous), or `none`. The
  endpoint starts only when enabled.

Two read verbs exist because a version number is not an answer: `status` reported
only the snapshot version, so nothing short of reading the file on the server
told an operator which domains are actually served, with which functions,
scripts and dial plan — and the file on disk is not necessarily what the router
loaded. The same reasoning added the media-server listing.

---

## 11. Observability

`Kelix.Metrics` exposes Prometheus metrics and `/health` on the same Bandit
frontal. Dispatch and registrar events are labelled by domain, so a multi-tenant
node is readable per tenant.

Gauges are sampled by **one poller on one tick**: a module exporting
`poll_metrics/0` is sampled on that tick rather than running its own timer, and a
module exporting `status/0` contributes a line to `kelictl status`. The core
names no module in either case — a module exporting neither contributes nothing.
The tick is `[metrics] interval_ms` (default 15 000 ms).

The `/metrics` answer carries `Content-Type: text/plain; version=0.0.4;
charset=utf-8`; when the reporter is not running (metrics disabled) the route
answers `503`, never an empty `200`. Besides the seam counters, the surface exports
`kelix_build_info{version}` (always `1` — the release lives in the label),
`kelix_dispatch_duration_seconds` (dispatch entry → decision, by `outcome`),
`kelix_instance_ended_count{outcome}` (from the instance finalizer's `:child_exit`),
and `kelix_security_incident_count{type, realm}` — the counter half of the
fail2ban feed, emitted by `Kelix.Security.IncidentReporter` **after** the
`[security] ignore` filter, so alerting can read `rate(...[5m])` instead of
parsing the log file. `kelix_mcu_participants` is a histogram: the conference uid
is deliberately not a label (unbounded cardinality).

**Security incidents** are the other observable. Anything in the stack that sees
someone knocking — a transport refusing a packet, the router refusing a domain, the
auth module refusing a credential, the control API refusing a token — builds an
`Elixip.Security.Incident` and calls `Elixip.Security.report/1`, the library's one
entry point. The library keeps no sink: `Kelix.Config` names
`Kelix.Security.IncidentReporter` in the `:elixip2` app env (`:security_sink`, the
`{module, fun}` convention of `:sequence_output` and `:mediaserver_selector`), and
the reporter writes each incident twice — to the logger as a warning, and to
`[security] log_file`, one timestamped line per incident, opened and closed per
batch so rotation needs no signal. The line's shape is a contract with the
fail2ban filters shipped under `packaging/fail2ban/`, pinned by
`fail2ban_filter_test.exs`. The incident types, their raising points and what is
deliberately not one are in [fail2ban-plan.md](fail2ban-plan.md) §3.

### 11.1 Scenario journals

An operator turns the journal of a live call on and off
(`Kelix.Control.debug_scenario/3`, `kelictl debug <id> on|off`, a kelescope row
action). The node keeps the journal as data; `kelictl` and kelescope render it.

- **One journal per instance**, keyed by the monitor's instance id. FSL starts no
  journal again after `off`, so a second `on` answers `{:error, :journal_written}`.
- **`Kelix.Traces`** stores what `SIP.FSL.Host.journal_events/2` hands it
  ([DESIGN-FSL.md](DESIGN-FSL.md#310-journal_events2--where-a-journal-goes)),
  monitors the instance (`running`), expires entries after `[debug]
  trace_retention`, evicts the oldest past `max_traces`, and cuts a journal at
  `max_trace_bytes` of message text with a `:cut` event. Memory only: a restart
  keeps nothing.
- **Messages are kept as text**, body decoded (`SIPMsg` and
  `SIP.Msg.BodyCoding`, `deflate` and `gzip`, inflation bounded by
  `max_message_size`), clipped at 8 KiB per message. A MESSAGE's content is never
  recorded (`redacted: true`).
- **The monitor row** carries `traced: true` while a journal is on (`●` in
  `kelictl monitor`).
- **`kelictl debug show <id>`** draws a text ladder (one column per lane, one line
  per event, `(r)` for a retransmission, `--full` for the bodies);
  `--format-puml` renders PlantUML through `FSL.Diagram.PlantUML`. `GET /traces`
  and `GET /traces/:id` answer the same data as JSON.

The contract kelescope codes against, all in `Kelix.Control`:

```elixir
# monitor rows (subscribe_monitor/1, monitor/0) carry
traced: boolean()

debug_scenario(id, :on | :off, admin)
  :: :ok | {:error, :not_found} | {:error, :journal_written}

subscribe_traces(pid) :: %{limits: %{trace_retention:, max_traces:, max_trace_bytes:},
                           traces: [summary]}
unsubscribe_traces(pid) :: :ok
traces() :: [summary]                        # least recently written first
# pushed: {:kelix_traces, {:upsert, summary}}   — stored, and again when the instance ends
#         {:kelix_traces, {:remove, id}}        — expired or evicted

summary :: %{id:, scenario:, domain:, script:, written_at:, expires_at:,
             running: boolean, sip_count:, bytes:}

trace(id) :: {:ok, summary + %{meta: meta, events: [event]}} | {:error, :not_found}

meta :: %{scenario:, pid:, slot:, joined_in:, config:, t0:}
        # config may hold secrets: mask with FSL.Diagram.mask/2 before showing

event ::                                     # oldest first; `at` in monotonic µs
    %{kind: :transition, at:, to:, event:, type:}
  | %{kind: :command, at:, type:, name:}
  | %{kind: :terminal, at:, outcome: :succeeded | :failed | :aborted, reason:, type:}
  | %{kind: :message, at:, dir: :in | :out,
      lane:,                                 # the Call-ID
      party:,                                # the leg tag
      peer:,                                 # "10.0.0.1:5060/udp"
      label:,                                # "INVITE #1 +SDP"
      reply:, repeat:,
      body:,                                 # the message as text, body decoded
      clipped:, redacted:,
      decoded_from: "deflate" | "gzip" | nil,
      method:, code:, reason:, cseq:, sdp:}
  | %{kind: :cut, at:}
  # any other kind: skip it
```

Everything is plain data and crosses the distribution as is. A node older than a
field sends none (`redacted` reads `false`).

### 11.2 Debug triggers

A rule journals the next runs of a script, before they start
([debug-triggers-plan.md](debug-triggers-plan.md)). One rule per `{domain,
script}`: N runs within a window, at most one filter (`caller`, `callee`,
`source`).

- **`Kelix.DebugTriggers`** owns the rules, mirrored in a protected ETS table.
  It sits after `Kelix.Domains` (a rule names a script its domain serves) and
  before `Kelix.InstancePool` in the supervision tree.
- **The pool claims.** `InstancePool.spawn_instance/9` calls `claim/4` once the
  slot and the script are secured, right before the spawn. A pair without a rule
  costs one ETS lookup in the pool process; a matching run is counted in the
  store's own process, so N is exact under concurrency. A matching run spawns
  with `config_overrides: [debug: true]`: `FSL.Runner` opens the journal before
  `initial_state`, and `SIP.FSL.Host.journal_started/1` records the request that
  started it. A missing store answers `:no`: a rule never refuses a call.
- **The filters read the request through `SIP.Msg.Ops`**: `caller_users/1`,
  `callee_users/1`, `source_ip/1`. The store asks, it does not parse.
- **The journal's origin.** The instance row carries `journal_origin: :rule`;
  `Kelix.Traces` files the journal under `origin: :rule`, every other one under
  `:operator`.
- **Orphans.** `Kelix.Domains` calls `prune/1` after every snapshot it accepts,
  from the caller's process: the store reads `Kelix.Domains.current/0` while it
  validates a rule, so a call from inside `Kelix.Domains` could deadlock.
- **State file.** `/var/lib/kelixip/debug_triggers.json` (next to
  `domains.toml`; `:kelixip, :debug_triggers_path` overrides it), rewritten
  through a `.tmp` and a rename on every change. `set` and `remove` fail when it
  cannot be written; a claim or an end is logged and kept in memory. Expired
  rules are dropped at boot; an unreadable file is moved to `.corrupt`.
- **Timers.** One per rule, re-armed at most daily: `Process.send_after/3` takes
  at most ~49 days, and a rule lasts up to 12 months.

The contract kelescope codes against, in `Kelix.Control`:

```elixir
debug_triggers(domain \\ nil) :: [rule]        # the one ending first first
debug_trigger(domain, script) :: {:ok, rule} | {:error, :not_found}
set_debug_trigger(domain, script, attrs, actor: admin) :: {:ok, rule} | {:error, reason}
  # attrs, string or atom keys: count, duration ("2h", "3mo" or seconds),
  # and caller | callee | source, flat or as a `filter` map
remove_debug_trigger(domain, script, actor: admin) :: :ok | {:error, reason}
domain_scripts(domain) :: {:ok, [script]} | {:error, :not_found}
debug_trigger_error(reason) :: {:not_found | :invalid | :unavailable, message}

subscribe_debug_triggers(pid) :: %{rules: [rule]}
unsubscribe_debug_triggers(pid) :: :ok
# pushed: {:kelix_debug_triggers, {:upsert, rule}}                 — set, or a run counted
#         {:kelix_debug_triggers, {:remove, {domain, script}, why}} — :exhausted | :expired
#                                                                    | :removed | :orphan

rule :: %{domain:, script:, total:, remaining:,
          filter: nil | %{caller:} | %{callee:} | %{source:},
          created_at:, expires_at:, created_by:, seconds_left:}
```

---

## 12. Packaging

The release embeds ERTS, so it is **natively linked**: the build must run on the
target OS. Two package families are produced from one staging tree — RPM for
Alma Linux 9, deb for Ubuntu/Debian — plus a container-based build for either
from any host.

The split follows §1: one **core** package (release, `kelictl`, systemd unit,
`/etc/kelixip` defaults as `%config(noreplace)`) and **one package per module**,
each installing its `.beam` files into `module_dir`. Installing the core gives a
node that boots and does nothing; a deployment adds exactly the modules it wants.

FHS layout, a systemd unit, and configuration that survives an upgrade are the
whole of the operator contract. The build procedures are in
[BUILD.md](../../BUILD.md), the packaging tree in
[packaging/README.md](../../packaging/README.md).

---

## 13. Invariants

1. The core ships no SIP function; the build enforces it, not a convention (§1).
2. Listeners start last, after the router is able to route (§2).
3. A failed configuration or a broken script aborts the boot, loudly (§3, §5).
4. A reload never interrupts a call and never waits for one (§5).
5. The core names no module at compile time; resolution is by configured name
   (§7).
6. A module declares its control surface once; REST and CLI derive from it (§7).
7. A module's beams are loaded — and reloaded — together, companions included
   (§7).
8. A script asks a module what happened (`:registered` / `:unregistered`); it
   never re-derives it from the message (§8.1).
9. Authentication is enforced at the frontal boundary, never inside a module
   (§7, §10).
