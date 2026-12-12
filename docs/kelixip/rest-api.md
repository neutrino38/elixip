# REST control API (core)

> **Status: implemented (P8).** The REST frontal is `Kelix.ControlAPI` (a
> `Plug.Router` served by Bandit), the auth boundary is `Kelix.ControlAPI.Auth`,
> and `Kelix.ControlAPI.Endpoint` starts the server only when
> `[control_api].enabled`. Every route is a thin translation onto the same
> `Kelix.Control` function `kelictl` calls.

The REST API is the second frontal onto the same control layer as `kelictl` —
**one operation, two frontals**, so parity is automatic.

## Enabling & authentication (boundary concern)

Auth is enforced at the frontal boundary, before any command runs — the command
logic never inspects credentials. Configured in `config.toml`:

```toml
[control_api]
enabled = true
addr    = "127.0.0.1"   # loopback by default; network exposure = explicit
port    = 8090
auth    = "token"       # "token" (Bearer) | "mtls" | "none"
token   = "change-me"   # required when auth = "token"

# For auth = "mtls", provide the server cert/key and the CA that signs the
# accepted client certificates:
# cert   = "/etc/kelixip/tls/server.pem"
# key    = "/etc/kelixip/tls/server.key"
# cacert = "/etc/kelixip/tls/client-ca.pem"
```

Absent `[control_api]` (or `enabled = false`) → the server is not started.

- `token` (default) — a single admin **Bearer** token, constant-time compare.
  Bind on loopback (`addr`) unless exposure is intended.
- `mtls` — HTTPS with `verify_peer` + `fail_if_no_peer_cert`: the TLS layer
  rejects a client that presents no certificate signed by `cacert`.
- `none` — trusted local only (no credential).

The basic model is a **single admin token** (all commands, all domains, including
module endpoints); per-domain RBAC is roadmap.

A rejected request returns `401` (missing/invalid token) or `403` (mtls, no client
cert) with a JSON body `{"error": "…"}`.

## Core endpoints

| Method & path | R/W | Maps to |
|---|---|---|
| `GET /status` | R | `kelictl status` |
| `GET /scenarios` | R | `kelictl monitor` |
| `GET /registrations` | R | `kelictl registration list` — [registrar](modules/registrar.md#control-commands) |
| `GET /domains` | R | `kelictl domain list` |
| `GET /domains/<domain>` | R | `kelictl domain show` |
| `GET /domains/<domain>/registrations` | R | `kelictl registration list <domain>` — *idem* |
| `GET /domains/<domain>/registrations/<aor>` | R | `kelictl registration show` — *idem* |
| `GET /mediaservers` | R | `kelictl mediaserver list` |
| `GET /mediaservers/<name>` | R | `kelictl mediaserver show` |
| `GET /modules` | R | `kelictl module list` |
| `GET /modules/<name>` | R | `kelictl <name> help` |
| `DELETE /domains/<domain>/registrations/<aor>` | W | `kelictl registration remove` — *idem* |
| `POST /scenarios/<id>/shutdown` | W | `kelictl stop` |
| `POST /scenarios/<id>/debug` (body `{"enabled": true\|false}`) | W | `kelictl debug <id> on\|off` — `409` when the journal was already written |
| `GET /traces` | R | `kelictl debug list` — each journal carries `origin`, `rule` or `operator` |
| `GET /debug/triggers[?domain=]` | R | `kelictl debug trigger list` — see [below](#debug-triggers) |
| `GET /debug/triggers/<domain>/<script>` | R | `kelictl debug trigger show` — *idem* |
| `PUT /debug/triggers/<domain>/<script>` | W | `kelictl debug trigger set` — *idem* |
| `DELETE /debug/triggers/<domain>/<script>` | W | `kelictl debug trigger remove` — `204` — *idem* |
| `GET /traces/<id>` | R | the journal of `kelictl debug show <id>`, **unrendered**: its summary, `meta` (the scenario's config with its secrets masked) and `events` (the `FSL.Journal` events, SIP messages with their text). Drawing it is the client's job |
| `POST /scripts/reload[?notify=1]` | W | `kelictl reload-script` |
| `POST /scripts/<name>/run` (body `{"domain": …, "args": {…}}`) | W | `kelictl run` — start a script now; `202 {"result": {"id": n}}`, see [below](#running-a-script-on-demand) |
| `POST /domains/reload` | W | `kelictl domain reload-all` |
| `POST`, `PATCH`, `PUT`, `DELETE /domains/…` | W | `kelictl domain create\|delete\|<domain> …` — see [below](#editing-domains) |
| `POST /reload-all` | W | `kelictl reload-all` (what `systemctl reload` runs) |
| `POST /modules/<name>/reload` | W | `kelictl module reload` |
| `POST /mediaservers/<name>` | W | `kelictl mediaserver enable\|disable` |
| `PUT /log/level` | W | `kelictl log-level` |
| `POST /drain` / `POST /undrain` | W | `kelictl drain` / `kelictl undrain` |
| `POST /graceful-shutdown` | W | `kelictl graceful-shutdown` |

Request bodies are JSON (`Content-Type: application/json`); responses are JSON.
Result mapping: `:ok` → `200 {"result":"ok"}`; not-found → `404`; a bad
argument → `400`; `graceful-shutdown` → `202 {"result":"draining"}`.

`POST /reload-all` answers a per-stage report — `200` when it was applied, `400` when
it was refused (the body says by what, and nothing was changed):

```json
{
  "domains": "ok",
  "version": 4,
  "scripts": {"registrar.exs": 1, "mcu.exs": 2},
  "modules": {"registrar": "unchanged", "mcu": ["skipped", "restart_required"]}
}
```

On a refusal, `domains` carries the reason and the later stages are empty — the
running configuration is unchanged:

```json
{
  "domains": ["error", "1 script(s) rejected:\n  - domain example.com [domain.registrar]: …"],
  "version": 4,
  "scripts": {},
  "modules": {}
}
```

`GET /domains` returns the list of these objects, in `domains.toml` order;
`GET /domains/<domain>` returns one (matched on the name **or** an alias,
case-insensitively) or `404`. Both read the live snapshot — what the router uses
now, not what is on disk. `dial_plan` is ordered and first-match-wins, the
catch-all being the entry with `"default": true` (and no `pattern`); a function
absent from `functions` is not served on that domain (`registrar` is then `null`
and `presence` an empty list).

`presence` is a **list**, one entry per event package the domain serves, each
naming the script serving `SUBSCRIBE` and the one serving `PUBLISH` — `null` when
the package declares none, which is a `405`.

Every place a `script` appears — the `dial_plan` entries and the function blocks —
carries the **`module`** the BEAM actually runs for it and its load **`version`**, as
soon as the script is loaded (both keys are absent until then). The module comes from
the file's own `defmodule`, not from its name, so it is the only reliable answer to
"what does this rule run". A **`stale`** key is added *only when it is one*, comparing
the loaded code with the file at read time: `"changed"` (edited since load — a
`reload-script` would pick it up), `"missing"` (the file is gone; the loaded version
keeps serving) or `"unknown"` (it could not be stat'ed at load).

```json
{
  "name": "example.com",
  "aliases": ["example.fr"],
  "max_calls": 500,
  "functions": ["registrar", "calls", "presence"],
  "registrar": {
    "script": "registrar.exs", "default_expires": 3600,
    "module": "Registrar.Example.V1", "version": 1
  },
  "presence": [
    {
      "event_package": "presence",
      "subscribe": [
        {"pattern": "rls", "default": false, "script": "presence-rls.exs",
         "module": "Kelix.PresenceRls.V1", "version": 1},
        {"pattern": null, "default": true, "script": "presence-subscribe.exs",
         "module": "Kelix.PresenceSubscribe.V1", "version": 1}
      ],
      "publish": {"script": "presence-publish.exs",
                  "module": "Kelix.PresencePublish.V1", "version": 1}
    }
  ],
  "dial_plan": [
    {"pattern": "0[1-9]XXXXXXXX", "default": false, "script": "user2pstn.exs",
     "module": "User2Pstn.V1", "version": 1},
    {"pattern": null, "default": true, "script": "catchall.exs",
     "module": "Catchall.V3", "version": 3, "stale": "changed"}
  ],
  "active_calls": 0,
  "registrations": 0
}
```

**Registrations are a sub-resource of the domain** — an AOR is only unique within a
domain, so it is addressed as `/domains/<domain>/registrations/<aor>` and never as a
query filter. The three registration routes, their payloads and what each field of a
binding means are documented with the module whose store they read:
**[modules/registrar.md](modules/registrar.md#control-commands)**.

`GET /mediaservers` returns the `[mediaserver.pool.*]` entries in config order
(the round-robin order); `GET /mediaservers/<name>` returns one or `404`.
`enabled` is the operator switch (`POST /mediaservers/<name>` flips it), `healthy`
the pool's own probe, and `modules` what each module driving that server says
about it — the `mcu` module holds its own control channel, so its `status` and the
pool's `healthy` are two different healths of the same box (see
[administration](administration.md)). A module contributes its own shape; the
core adds nothing to it.

`server` is the media server's own answer on its `GET /status/general` endpoint,
passed through **verbatim** — version, real codec capabilities, text transports,
encryption, addressing profiles, load. `"unknown"` on a server that does not
describe itself. Two warnings for whoever consumes it:

* `capabilities.video.decode` and `capabilities.video.encode` are different
  lists (the server decodes codecs it cannot encode), so read the one matching
  the direction you need;
* the body is the media server's schema, not ours. It is not reshaped here, on
  purpose: rewriting it would make this a copy, and a copy drifts. The field
  reference is the mediaserver repository, `docs/reference/status-http.md`.

```json
{
  "name": "mcu1",
  "module": "mendooze",
  "url": "http://10.0.0.1:8080",
  "enabled": true,
  "healthy": true,
  "modules": {
    "mcu": {"name": "mcu1", "url": "http://10.0.0.1:8080", "status": "up", "queue_id": "q-42"}
  }
}
```

```bash
TOKEN=change-me
BASE=http://127.0.0.1:8090

# read verbs
curl -s -H "Authorization: Bearer $TOKEN" $BASE/status
curl -s -H "Authorization: Bearer $TOKEN" $BASE/scenarios
curl -s -H "Authorization: Bearer $TOKEN" $BASE/domains
curl -s -H "Authorization: Bearer $TOKEN" $BASE/domains/example.com
curl -s -H "Authorization: Bearer $TOKEN" $BASE/mediaservers
curl -s -H "Authorization: Bearer $TOKEN" $BASE/mediaservers/mcu1

# the registration routes have their own examples in modules/registrar.md

# write verbs
curl -s -X POST   -H "Authorization: Bearer $TOKEN" $BASE/scenarios/42/shutdown
curl -s -X POST   -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"names":["uas_register"]}' "$BASE/scripts/reload?notify=1"
curl -s -X POST   -H "Authorization: Bearer $TOKEN" $BASE/domains/reload
curl -s -X POST   -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","args":{"to":"+33123456789"}}' $BASE/scripts/dial.exs/run
curl -s -X POST   -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"enabled":false}' $BASE/mediaservers/mcu1
curl -s -X PUT    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"level":"debug"}' $BASE/log/level
curl -s -X POST   -H "Authorization: Bearer $TOKEN" $BASE/graceful-shutdown
```

## Editing domains

One route per `kelictl domain` command: a domain is created, then edited one element
at a time, and every write is written to `domains.toml`. `kelictl domain help`
lists the same commands; the design is `docs/design/dynamic-domains-plan.md`.

| Route | Body | `kelictl domain …` |
|---|---|---|
| `POST /domains` | `{"name", "aliases", "max_calls"}` | `create <d>` |
| `DELETE /domains/<d>` | | `delete <d>` |
| `PATCH /domains/<d>` | `{"max_calls"}` | `<d> set` |
| `POST /domains/<d>/aliases` | `{"host"}` | `<d> alias add` |
| `DELETE /domains/<d>/aliases/<host>` | | `<d> alias remove` |
| `PATCH /domains/<d>/registrar` | `{"script", "default_expires", "min_expires", "keepalive_period"}` | `<d> registrar set` |
| `DELETE /domains/<d>/registrar` | | `<d> registrar remove` |
| `POST /domains/<d>/presence` | `{"package", "subscribe", "publish"}` | `<d> presence add` |
| `PATCH /domains/<d>/presence/<package>` | `{"subscribe", "publish"}` | `<d> presence set` |
| `DELETE /domains/<d>/presence/<package>` | | `<d> presence remove` |
| `POST /domains/<d>/<list>` | `{"pattern", "script", "idle_timeout", "at"}` | `<d> <list> add` |
| `PATCH /domains/<d>/<list>/<n>` | `{"pattern", "script", "idle_timeout"}` | `<d> <list> update <n>` |
| `POST /domains/<d>/<list>/<n>/move` | `{"to"}` | `<d> <list> move <n>` |
| `DELETE /domains/<d>/<list>/<n>` | | `<d> <list> remove <n>` |
| `PUT /domains/<d>/options/keepalive` | `{"script"}` | `<d> options keepalive set` |
| `DELETE /domains/<d>/options/keepalive` | | `<d> options keepalive remove` |

- `<d>` is the domain's name, never an alias.
- `<list>` is `calls`, `chat`, `options` or `presence/<package>/subscribe`.
  `idle_timeout` exists for `chat` only.
- `<n>` is a rule number, 1-based, in the order `GET /domains/<d>` lists the rules.
  The `options` rules are numbered without the keepalive.
- `pattern` is a dial pattern, or `"default"` for the catch-all. A rule added without
  `at` goes just before the catch-all.
- `"none"` (or `null`) removes an optional key: `{"max_calls": "none"}`.
- Integers are accepted as numbers or as strings.

**The version.** `GET /domains/<d>` returns `version`, the version of the domains it
was read from. Send it back as `version`, in the body or in the query string
(`?version=12`). If the domains changed since, the write answers `409 conflict` and
nothing is applied. A rule number read before another write may name another rule
after it: send the version with every command that names a rule. Without `version`,
the command applies to the domains as they are when it runs.

**Who asked.** The `X-Kelix-Admin` header names the person behind the request. The
node logs it with every write (`by admin=alice`), or `unknown` without the header.

**The answer.** A success returns the new version:

```json
{"result": {"name": "example.com", "version": 13}}
```

A creation (`POST /domains`, an alias, a package, a rule) answers `201` with a
`Location` header. A new rule also returns `at`, the number it took:
`{"result": {"name": "example.com", "version": 14, "at": 2}}` and
`Location: /domains/example.com/calls/2`.

`DELETE /domains/<d>` stops every scenario of the domain and purges its registrations
and its presence states. It does not ask for confirmation. The answer counts the
scenarios asked to stop, and says what each purge did:

```json
{"result": {"name": "example.com", "version": 15, "stopped": 3,
            "purged": {"registrar": {"purged": 12}, "presence": "not_loaded"}}}
```

A purge that failed shows as `{"error": "…"}`. The domain is deleted anyway.

**The refusals.** Nothing is applied. The body is
`{"error": "<reason>", "message": "…"}`: test `error`, show `message`.

| Status | `error` | When |
|---|---|---|
| `400` | `invalid` | a bad argument, or a result the parser refuses (`message` is the parser's) |
| `400` | `scripts` | a script the domain names cannot be served |
| `404` | `not_found` | no such domain, alias, block, package or rule number |
| `409` | `exists` | the name, alias or package already exists |
| `409` | `conflict` | the domains changed since `version` |
| `409` | `file_changed` | `domains.toml` was edited by hand and not reloaded: `POST /domains/reload` first |
| `500` | `write_failed` | the file could not be written |
| `503` | `read_only` | the node cannot write the file; the body also carries `path`, `reason` and `user` |
| `503` | `no_domains_path` | the node reads no `domains.toml` |

`GET /status` says whether a write can succeed, checked at the time of the request:

- `domains_path`;
- `domains_writable` and, when it is `false`, `domains_write_error`;
- `domains_file_changed`: `true` when the file was edited by hand and not
  reloaded. Every write then answers `409 file_changed`.

```bash
H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'X-Kelix-Admin: alice')

curl -s -X POST  "${H[@]}" -d '{"name":"example.com","aliases":["example.fr"]}' $BASE/domains
curl -s -X PATCH "${H[@]}" -d '{"script":"registrar.exs"}' $BASE/domains/example.com/registrar
curl -s -X POST  "${H[@]}" -d '{"pattern":"default","script":"catchall.exs"}' \
     $BASE/domains/example.com/calls
curl -s -X POST  "${H[@]}" -d '{"to":1,"version":14}' $BASE/domains/example.com/calls/2/move
curl -s -X DELETE "${H[@]}" "$BASE/domains/example.com/calls/2?version=15"
curl -s -X DELETE "${H[@]}" $BASE/domains/example.com
```

## Running a script on demand

`POST /scripts/<name>/run` starts an instance of a script that no SIP request
started — a call the node places, a test, a job. The script is the domain's like any
other: resolved in `script_dir`, loaded and checked as the dial plan's are, counted in
the domain's `max_calls`, listed by `GET /scenarios` and stopped by
`POST /scenarios/<id>/shutdown`. It runs with the overrides a routed instance gets
(its `domain`, the media server the pool selected), but with no dialog and no inbound
request.

```json
{"domain": "example.com", "args": {"to": "+33123456789"}}
```

`domain` is matched like inbound traffic (name or alias). `args` (optional, an
object) reaches the instance's appdata as `run_args`, keys as strings:

```elixir
args = appdata_get(:run_args) || %{}
callee = Map.get(args, "to")
```

| Status | When |
|---|---|
| `202` `{"result": {"id": n}}` | started; `n` is the monitor id |
| `400` | no `domain`, `args` not an object, or a name that is a path — `<name>` is a file of `script_dir`, never a path |
| `404` | no such domain |
| `422` | the script does not load (missing, does not compile, no `on_shutdown`…) |
| `503` | the domain's or the server's `max_calls` is reached |

The response comes as soon as the instance is started: how it ends is the monitor's
to show, and its journal (`POST /scenarios/<id>/debug`) is the way to follow it.

`kelictl run <name> <domain> [key=value…]` is the same verb; each `key=value`
becomes a string entry of `run_args`.

## Debug triggers

A debug trigger journals the next runs of one script on one domain
([administration](administration.md#journaling-the-next-runs-of-a-script)).
`<script>` is the rest of the path, so a script name holding a `/` needs no
encoding: `/debug/triggers/example.com/calls/relay.exs`.

```console
$ curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'X-Kelix-Admin: alice' \
     -H 'content-type: application/json' \
     -d '{"count": 5, "duration": "2h", "filter": {"caller": "1001"}}' \
     $BASE/debug/triggers/example.com/relay.exs
```

```json
{"result": {"domain": "example.com", "script": "relay.exs",
            "total": 5, "remaining": 5, "seconds_left": 7200,
            "filter": {"caller": "1001"},
            "created_at": "2026-11-06T14:02:11Z", "expires_at": "2026-11-06T16:02:11Z",
            "created_by": "alice"}}
```

The body of `PUT`:

| Key | Value |
|---|---|
| `count` | the runs to journal, 1 to `[debug] max_traces` |
| `duration` | `"30m"`, `"2h"`, `"7d"`, `"3mo"` (a month is 30 days, 12 at most), or seconds |
| `filter` | optional, one key: `caller`, `callee` or `source` |

`PUT` replaces the rule of the pair, if any. `GET /debug/triggers` answers the rules
of the node, the one ending first first; `?domain=` keeps one domain's. Each rule
carries `remaining`, `total` and `seconds_left`. `X-Kelix-Admin` names who asked; it
becomes `created_by` and goes to the node's log.

| Status | When |
|---|---|
| `200` | `GET`, `PUT`: the rule |
| `204` | `DELETE`: removed |
| `400` `{"error": "invalid", "message": …}` | a refused count, duration or filter, or an unknown key |
| `404` `{"error": "not_found", "message": …}` | no such domain, a script the domain does not serve, or no rule |
| `503` `{"error": "unavailable", "message": …}` | `/var/lib/kelixip/debug_triggers.json` cannot be written |

## Module endpoints

Modules register their commands into `Kelix.Control.Registry` from the same
`describe_control/0` declaration that produces their `kelictl` sub-commands (see
[modules/README.md](modules/README.md#module-administration-kelictl--rest-api)). A command
declares a **path template** relative to `/modules/<name>`, so it is reachable
both as a resource (`GET /modules/mcu/conferences/c-3f9a`) and in the flat form
`<method> /modules/<name>/<cmd>`, for a client that cannot build URLs. Both
dispatch to the same handler. The flat form takes a single-word command id only:
a command declared as several words (the queue module's `member add`, typed
`kelictl queue member add …`) is reached by its path template
(`POST /modules/queue/queues/:domain/:slug/members`).

Args are merged **path < query < body** (a body that tries to change a path
parameter is a `400`). The declaration also carries the HTTP concerns the frontal
derives: the success status (`201` on a creation), a `Location` template, and the
per-reason error statuses (that is how a module answers `409`). A command reached
with the wrong method → `405`; an undeclared one → `404`.

**Discovery.** `GET /modules` returns what every loaded module contributes and
`GET /modules/<name>` one module's surface — the command names, their methods,
their path templates and their arguments, plus the facade functions the module
exports to scripts. That is the same data `kelictl module list` / `kelictl <name>
help` render, so a client can build its URLs from the node instead of from
out-of-band documentation.

Of the shipped modules, [mcu](modules/mcu.md) contributes fourteen commands
(conferences, participants, recording and mosaic slots) — its endpoints are documented
one by one, with their payloads, in **[modules/mcu-api.md](modules/mcu-api.md)**;
`registrar` and `auth_db` contribute none.

## Observability

`/metrics` (Prometheus) and `/health` are served **separately**, on the
`[metrics]` port (loopback:9095 by default), not by this control API — no auth,
scraped by a local Prometheus. Enable with:

```toml
[metrics]
enabled = true
addr    = "127.0.0.1"
port    = 9095
```

- `GET /metrics` — Prometheus text. Metrics carry a `domain` label where natural:
  `kelix_dispatch_accepted_count` / `kelix_dispatch_rejected_count` (by
  `domain`,`function`,`code`), `kelix_registrar_event_count` (by `domain`,`event`),
  and the gauges `kelix_calls_active`, `kelix_registrations_active`,
  `kelix_mediaserver_up`.
- `GET /health` — `{"live":true,"ready":true}` with `200` when ready (config
  surfaces up), `503` while not ready — for systemd / orchestrators.
