# auth_db

Digest **authentication** backed by a `subscriber` table (Kamailio-style), in
MariaDB/MySQL or in PostgreSQL. It reads the stored **HA1** for a user and returns an
authentication **verdict**; it never composes the SIP response — the script maps
the verdict onto a `401`/`407` challenge, an accept, or a `403`.

It authenticates **any** request, not only `REGISTER`: `authenticate/3` is the
general form and `do_registration_auth/3` is it, applied to a registration.

## Loading

The `auth_db` block lives in **`config.toml`**. Its supervised service is a
connection pool to the database.

```toml
# config.toml
[module.auth_db]
host     = "127.0.0.1"
port     = 3306
database = "kamailio"
username = "kamailio"
password = "…"
```

```elixir
import Kelix.Mod.AuthDb, only: [authenticate: 3, challengeable?: 1]
```

## Parameters

| Key | Type | Default | Description |
|---|---|---|---|
| `driver` | string | `"mysql"` | SQL driver: `mysql` (MariaDB/MySQL) or `postgres` (PostgreSQL) |
| `host` | string | `"127.0.0.1"` | Database host |
| `port` | integer | `3306` (`5432` for `postgres`) | Database port |
| `database` | string | **required** | Schema holding the subscriber table |
| `username` | string | **required** | DB user |
| `password` | string | — | DB password |
| `table` | string | `"subscriber"` | Subscriber table name |
| `ha1_column` | string | `"ha1"` | Column holding the HA1 digest |
| `user_column` | string | `"username"` | Column matched against the SIP username |
| `domain_column` | string | `"domain"` | Column matched against the realm |
| `password_hash` | string | `"md5"` | HA1 hash: `md5` or `sha256` |
| `identity_check` | string | `"strict"` for REGISTER, `"warn"` otherwise | What to do when the digest proves one identity and the request claims another: `strict` (403), `warn` (allow + log), `off`; an explicit value overrides both defaults |
| `call_timeout_ms` | integer | `5000` | Upper bound on a DB query / facade call (ms) |
| `pool_size` | integer | `4` | Connections kept open to the base. `1` serialises every REGISTER behind one socket |
| `connect_timeout_ms` | integer | `5000` | Upper bound on establishing one connection |
| `ssl_verify` | boolean | `true` | Verify the certificate chain and DNS hostname/IP SAN. `false` is an explicit encrypted-but-unverified exception |
| `ssl_ca_cert_file` | string | — | Readable private CA that **replaces** the Certifi public bundle; absent/empty uses that public bundle |
| `ssl` | boolean | — | `true` is redundant (TLS is tried anyway); `false` asks for cleartext outright, and needs the key below to confirm it |
| `allow_insecure_db_connection` | boolean | `false` | Accept cleartext only after an explicit TLS refusal. **The only way** to end up unencrypted; it does not disable `ssl_verify` |

The realm used for lookup and digest is the **domain's nominal name** (aliases
fold to it).

The keys that say where the server is and how to reach it — `driver`, `host`,
`port`, `ssl`, `ssl_verify`, `ssl_ca_cert_file`, `allow_insecure_db_connection`,
`connect_timeout_ms` — may instead come from a `[database]` block in
`config.toml`, shared with every SQL module. A key set in `[module.auth_db]` wins.
`database`, `username`, `password` and `pool_size` are never inherited.

```toml
# config.toml
[database]
driver = "postgres"
host   = "db.example.net"

[module.auth_db]
database = "kamailio"
username = "kamailio_ro"
password = "secret"
```

## The link to the database

The module's supervised service is a **permanent connection pool**
(`Kelix.Mod.AuthDb.Pool`, registered `Kelix.Mod.AuthDb.Conn`): `pool_size`
connections opened once and kept open — a query never connects. DBConnection pings
the idle ones about every second, so the server's `wait_timeout` never cuts them
and a dead socket is noticed in seconds; a base that restarts is reconnected
automatically with a 1 s → 30 s backoff. A base that is **down at boot does not
abort the boot**: the pool retries in the background and every authentication
answers `500` until it answers.

### TLS first, cleartext only when the block says so

TLS is **always tried first**, whether or not the block mentions it: an operator
who configured nothing gets an encrypted **and authenticated** link to the table
holding every subscriber's HA1. The choice is made by a **synchronous driver
handshake**, so asynchronous DBConnection backoff cannot hide the original TLS
error.

| The handshake… | `allow_insecure_db_connection` | The pool opens |
|---|---|---|
| completes TLS with a trusted chain and matching identity | anything | **TLS**, verification required |
| explicitly refuses TLS, then answers in clear | `true` | **cleartext**, logged as the downgrade it is |
| explicitly refuses TLS | absent | **TLS** — nothing works, every auth answers `500` |
| fails CA/hostname validation, or fails for an indeterminate reason | anything | **TLS** — no cleartext probe is even attempted |
| explicitly refuses TLS and does not answer in clear | anything | **TLS**, retried in the background |

Only MyXQL's `:server_does_not_support_ssl` and Postgrex's
`%Postgrex.Error{message: "ssl not available"}` are explicit refusals. A forged
refusal remains possible on an attackable network: setting the insecure flag
consents to that availability downgrade; it is not a MITM defence.

Without a private CA, the pool trusts the **Certifi public bundle** shipped with
the release and checks the DNS hostname. `ssl_ca_cert_file` names a readable
private CA that **replaces** this bundle, never a store unioned with it. An IP
literal disables SNI and is checked explicitly against an `iPAddress` SAN.

`ssl_verify = false` is the separate exception for a self-signed development
server: TLS stays encrypted but chain and hostname verification are disabled, with
a warning in the logs and `disabled` in `show`. `allow_insecure_db_connection`
does not imply it.

`ssl = false` asks for cleartext directly and goes through the **cleartext** gate:
without `allow_insecure_db_connection = true` the block is refused at load (and the
module is not started). Cleartext therefore always implies explicit confirmation.

The transport is negotiated at **start**, which is what a `systemctl restart
kelixip` or a `kelictl module reload auth_db` re-does (the module has no
`reload/2`, so its child is restarted cleanly). A base that gains or loses TLS
while the node runs is not re-negotiated on the fly.

## Prerequisites

A Kamailio-style `subscriber` table where the secret is stored as the **HA1**:

```
ha1 = H(username : realm : password)      # H = md5 (default) or sha256
```

No cleartext password is needed. If your schema differs, remap the columns with
`table` / `ha1_column` / `user_column` / `domain_column`.

### Database privileges

The DB user the pool connects as needs, at minimum:

| Usage | Privileges on the subscriber table |
|---|---|
| authentication only (`authenticate/3`, `lookup_ha1/2`) | `SELECT` |
| + the `user …` control commands | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |

**PostgreSQL adds one non-obvious requirement**: when the `id` column is
`SERIAL`, an `INSERT` that does not name it calls `nextval()` on the backing
sequence implicitly — and sequence privileges are **separate** from table
privileges. Without `USAGE` on the sequence, `user create` fails with
`42501 insufficient_privilege: permission denied for sequence subscriber_id_seq`
while `user list`/`show` keep working (`UPDATE`/`DELETE` never call `nextval`).
Grant it explicitly:

```sql
-- PostgreSQL
GRANT SELECT, INSERT, UPDATE, DELETE ON subscriber TO kelixip;
GRANT USAGE, SELECT ON SEQUENCE subscriber_id_seq TO kelixip;
-- or, to cover every sequence of the schema, present and future:
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO kelixip;
```

```sql
-- MariaDB/MySQL — no sequence, AUTO_INCREMENT needs no extra grant
GRANT SELECT, INSERT, UPDATE, DELETE ON kamailio.subscriber TO 'kelixip'@'%';
```

A read-only account (authentication without the `user …` commands) keeps just
the `SELECT`.

## Facades

### `authenticate/3`

```elixir
authenticate(req, realm, opts \\ []) ::
  {:ok, %{user: String.t(), realm: String.t()}}
  | {:requireauth, stale? :: boolean}
  | {:reject, code :: integer, reason :: String.t()}
```

The verdict for **any** request against `realm`:

| Verdict | Meaning | Script maps to |
|---|---|---|
| `{:ok, identity}` | Credentials valid; `identity.user` is the subscriber proved | proceed |
| `{:requireauth, false}` | No/forged credentials | `401`/`407` with a **fresh** nonce |
| `{:requireauth, true}` | Nonce stale or replayed | `401`/`407` with `stale=true` |
| `{:reject, 403, _}` | Wrong password / unknown user / realm mismatch / identity mismatch | `403 Forbidden` |
| `{:reject, 500, _}` | DB error or service down | `500 Server Internal Error` |

Supports RFC 2617 `qop=auth` (with `nc` anti-replay) and the RFC 2069 fallback,
and reads `Authorization` as well as `Proxy-Authorization`.

**`realm` is the realm to require, and choosing it is the caller's job**, because
it differs by method: a `REGISTER` authenticates the holder of the AOR in `To`, an
`INVITE` authenticates the *caller*, whose realm is the domain of its `From` — not
necessarily the domain that routed the request. A script serving one domain passes
`sip_ctx.domain` and is right in both cases.

The digest covers the **method**, so a credential is not transferable between
requests: a registration's `Authorization` replayed on an `INVITE` is refused.

On TCP, TLS and WSS, an `{:ok, identity}` verdict also disarms that connection's
absolute **pre-authentication deadline**. Missing credentials, a challenge, a
stale nonce, a bad digest, a database error and an identity mismatch do not.
This only releases a transport resource after proof of the password: it does not
authorize a registration, an asserted identity or a call, which remain the
script's checks. A custom authentication backend must likewise call
`SIP.Transport.ImplHelpers.mark_authenticated(req)` after an equivalent successful
digest verification. An intentionally unauthenticated trunk must instead have
its listener pre-auth timeout explicitly disabled (`0` or `:infinity`); traffic,
keep-alives and failed authentication never extend a finite deadline.

`opts`:

| Option | Default | Meaning |
|---|---|---|
| `:identity_check` | `[module.auth_db] identity_check` (`strict` for REGISTER, `warn` otherwise) | `:strict` / `:warn` / `:off` — see below |
| `:identity` | `:auto` | Which claim to check: `:auto` (`To` for REGISTER, `From` otherwise), `:to`, `:from`, `:none` |
| `:ha1_lookup` | — | `fn user, realm -> {:ok, ha1} \| :notfound \| {:error, r}`, for tests |
| `:now`, `:max_age`, `:secret` | — | forwarded to nonce validation |

#### The identity check

A valid digest proves **who holds the password**. It does *not* prove that the
`From` is theirs. Without a check, Alice authenticates with her own credentials
and places a call as `From: Bob` — identity spoofing, and in a metered deployment,
fraud.

`identity_check` decides what happens on a mismatch. **REGISTER ships as
`strict`**: Alice's digest cannot bind Bob's AOR, and the comparison includes the
domain (aliases fold to the nominal domain). Other methods keep **`warn`** for
trunk compatibility. An explicit `strict`/`warn`/`off` configuration or per-call
option overrides both defaults; `warn`/`off` is therefore the reviewed trunk
exception, not the subscriber default.

A successful REGISTER verdict also carries `:registration_aor`, the AOR authorized
by that policy. Reference scripts pin the first authorized AOR to the dialog and
pass it to `Registrar.save_authorized/3`, which refuses any later AOR hop or
mismatch before changing a binding. `register-agent.exs` additionally revalidates
the current digest against both the current `To` and the pinned AOR before any
appdata mutation or save: a mismatch answers 403 even when the module-wide trunk
policy is `warn`/`off`, so those modes never confer a Queue login implicitly.
Only `:strict`, `:warn` and `:off` are valid per-call policies; any other value
fails closed with 403.

A refused request logs one line naming the cause (`bad_password`, `unknown_user`,
`bad_realm`) while the wire answer stays a bare `403` — nothing leaks whether the
account exists.

### `challengeable?/1`

```elixir
challengeable?(req) :: boolean
```

Should this request be authenticated at all? The rule is **an initial request,
other than `ACK` and `CANCEL`**:

- `ACK` has no response to carry a challenge (RFC 3261 §17.1.1.3);
- `CANCEL` must be accepted for the transaction it cancels (§22.1);
- `OPTIONS` is challengeable. The liveness ping never reaches a script that
  authenticates: the `keepalive` rule of `[[domain.options]]`, or the node itself,
  answers it;
- an **in-dialog** request (a To tag) was authenticated when the dialog was
  created; re-challenging mid-call breaks UAs and proves nothing new.

### `do_registration_auth/3`

```elixir
do_registration_auth(req, domain, opts \\ []) ::
  :ok | {:requireauth, boolean} | {:reject, integer, String.t()}
```

Compatibility wrapper around `authenticate/3` for a `REGISTER`: the identity
checked is the `To`, and a success answers the bare `:ok` older scripts match on.
New registrar scripts call `authenticate(req, domain, identity: :to)` instead and
keep the successful identity's `:registration_aor` for `save_authorized/3`.

### `fetch_credential/3`

```elixir
fetch_credential(username, realm, opts \\ []) ::
  {:ok, {:ha1, algorithm, hex}} | :notfound | {:error, term}
```

The secret, in the shape an authentication needs — **the backend's abstraction
point**. Everything above it (nonce, digest, identity) is storage-agnostic, so a
different backend is this one function rewritten. The algorithm comes back *with*
the credential because it is a property of the stored secret, not of the request.

See [DESIGN-AUTH.md](../../design/DESIGN-AUTH.md) for the rules behind these
verdicts, and [kelixip_roadmap.md](../../design/kelixip_roadmap.md#a-replaceable-authentication-backend) for where this leads
(an `Auth` behaviour, and a Diameter backend).

### `lookup_ha1/2`

```elixir
lookup_ha1(username, realm) ::
  {:ok, ha1} | :notfound | {:error, term} | {:error, :down}
```

The stored HA1 for `username`@`realm`. Returns `{:error, :down}` when the DB pool
is not running and `{:error, _}` on a query error; the query is bounded by
`call_timeout_ms`.

## Service building blocks

### `SBB.authenticate/1`

```elixir
use Kelix.Mod.AuthDb          # alias + the blocks this module publishes

AuthDb.SBB.authenticate(opts \\ [])
```

Runs the whole challenge cycle on the request the scenario is serving —
challenge, wait for the credentials, verify them, challenge again — and answers
one event. Written in a state of its own, with an `on_events` matching the
outcomes:

| Outcome | Data | Meaning |
|---|---|---|
| `{:auth, :authenticated, …}` | `%{user, realm}` | The digest checked out |
| `{:auth, :cancelled, …}` | `%{}` | The caller CANCELled the challenged request |
| `{:auth, :caller_gone, …}` | `%{reason}` | The dialog ended while waiting for credentials |
| `{:auth, :timeout, …}` | `%{block}` | No credentials came back before the block's deadline |
| `{:auth, :refused, …}` | `%{code, reason, attempts}` | `max_attempts` rejected attempts were answered |

`args`:

| Option | Default | Meaning |
|---|---|---|
| `:realm` | `sip_ctx.domain` | The realm to require |
| `:code` | `407` | `407` (Proxy-Authenticate) or `401` (WWW-Authenticate) |
| `:max_attempts` | `3` | Rejected attempts to answer before `:refused`; `:infinity` to answer within the deadline only |

Options of `sbb_fsm/2` are accepted too — `timeout:` overrides the block's own
32 s deadline.

A rejected attempt is answered and the block keeps waiting: a `403` is one
request's verdict, and a client that fixes its credentials is served. The
identity proved is recorded in the session context, so the leg the scenario
places next carries `P-Asserted-Identity: <sip:user@realm>` — unless the request
asks for `Privacy: id`, which asserts nothing.

The block also stamps the scenario's dialog with that identity: the digest is what
proves the caller is this user. [`dialog_state`](dialog_state.md) reports the call
under the user from then on — a call nobody authenticated is reported under no
one.

The facades stay available: a scenario needing another policy calls
`authenticate/3` and composes its own responses.

## Control commands

### `auth_db show`

```
kelictl auth_db show          [GET /modules/auth_db/db]
```

Where the subscriber-DB link points, how it is protected, and whether it answers
**right now**:

```
$ kelictl auth_db show
State:            up
Host:             db.example.com
Port:             3306
Database:         kamailio
Username:         kamailio
Table:            subscriber
Driver:           mysql
Tls:              true
Certificate:      required
Transport:        TLS, server certificate and hostname verification required
Pool size:        4
Query timeout ms: 5000
```

| Field | Says |
|---|---|
| `state` | `up` / `down` — a **live** `SELECT 1`, not a flag cached at boot |
| `error` | only when `down`: why, in one line |
| `host` `port` `database` `username` `table` `driver` | where it points, as the running pool was opened |
| `tls` | `true` / `false` — encrypted or not, the machine-readable answer |
| `certificate` | `required` (verification policy) / `disabled` (`ssl_verify = false`) / `-` on a cleartext link |
| `transport` | the policy in one line, **including why** it is what it is (a fallback that was taken names itself) |
| `pool_size` `query_timeout_ms` | the two bounds an operator tunes |

`required` describes the configured policy, not a claim that a handshake just
succeeded; the independent live `state` answers that question. `disabled` always
names the explicit `ssl_verify = false` exception.

The **password is never in it** — not in the command's output, not in the map the
REST route returns.

`down` is an answer, not an error: the command exits `0` and prints the reason, so
it stays usable exactly when the base is unreachable. It is also bounded — a pool
that does not answer within `call_timeout_ms` is reported, never joined. The one
thing it refuses is an argument (it takes none), which exits `2` rather than being
silently ignored.

### The `user …` commands — the registered accounts

The same table the verdicts read can be listed and edited from `kelictl` / REST
(kelescope's `/users` panel). The **realm of an account is the domain's canonical
name** (aliases fold to it), exactly as `lookup_ha1/2` reads it.

```
kelictl auth_db user list [domain]
kelictl auth_db user show <user@domain>
kelictl auth_db user create <user@domain> <password>        # or username=… domain=…
kelictl auth_db user update <user@domain> [new_aor=…] [password=…]
kelictl auth_db user delete <user@domain>
```

REST, on the declarations (`GET /modules/auth_db` lists them):

| Command | Route |
|---|---|
| `user list` | `GET /modules/auth_db/users?domain=…` |
| `user show` | `GET /modules/auth_db/users/:aor` |
| `user create` | `POST /modules/auth_db/users` → `201` |
| `user update` | `PUT`/`PATCH /modules/auth_db/users/:aor` |
| `user delete` | `DELETE /modules/auth_db/users/:aor` |

Args are string-keyed on both frontals (`aor`, `username` + `domain`, `password`,
`new_aor`, `domain`, plus `admin` — the operator identity, traced in the node's
audit log like every module command). The refusals, in this order — the base, the
arguments, the domain, then the write:

| Command | Errors |
|---|---|
| `user list` | `:unknown_domain` (400), `:down` (503) |
| `user show` | `:not_found` (404), `:down` |
| `user create` | `:invalid`, `:unknown_domain` (400), `:exists` (409), `:down` (503) |
| `user update` | `:invalid`, `:not_found` (404), `:exists` (409), `:unknown_domain` (400), `:down` |
| `user delete` | `:not_found` (404), `:down` |

`kelictl` maps them to its existing exit codes (2 usage, 3 not found, 4 conflict,
5 unavailable). `user update` needs at least one of `new_aor` / `password`; moving an
account to another served domain re-salts its HA1 with the new realm when a
password is given.

**The cleartext password only ever transits in `create`/`update`**: the node
hashes it to `ha1 = H(username : realm : password)` (`md5` or `sha256`, per
`password_hash`) *before* the INSERT/UPDATE. It is never stored in clear, never
returned by `list`/`show`, never logged — not even partially; the audit line
carries the command, the AOR and the `admin`, nothing else. On a command line the
password lands in the shell history (`kelictl auth_db help user create` says so);
prefer the REST API. And **no reply ever carries the HA1**: a row is
`%{username, domain, ha1_set}` — `ha1_set` only says whether a password is
defined.

Every successful write also pushes the change to the domain's subscribers (below).

## Live view: `subscribe_subscribers/2`

`Kelix.Control.subscribe_subscribers(pid, domain)` /
`unsubscribe_subscribers(pid, domain)` — kelescope's `/users` panel subscribes
per domain; `domain` is matched like inbound traffic (name **and** aliases,
case-insensitively) and answered with the canonical name:

```elixir
{:ok, %{domain: String.t(), owner: pid() | nil, subscribers: [row]}} | {:error, :not_found}
```

`row` is `%{username: String.t(), domain: String.t(), ha1_set: boolean()}` — never
the HA1 nor any secret. `pid` then receives, at each change of an account of that
domain only:

```elixir
{:kelix_subscribers, domain, {:upsert, row}}     # account created or changed
{:kelix_subscribers, domain, {:remove, aor}}      # account deleted; aor = "user@domain"
```

`owner` is the module's service process holding the subscription — monitor it and
re-subscribe on `:DOWN` (a module restart drops the subscribers with the pool).
`owner: nil` with an empty list means the module runs without a link to its base;
`{:error, :down}` means the base did not answer the snapshot's SELECT (tell the two
apart with `auth_db show`). A node that does not load `auth_db` at all answers
`owner: nil, subscribers: []`; an older node without the function answers
`{:badrpc, :undef}` over RPC, read the same way. Subscribers are monitored and
dropped on their `:DOWN`.

## Events

None.

## Examples

```toml
# config.toml
[module.auth_db]
database = "kamailio"
username = "kamailio"
password = "s3cret"
password_hash = "md5"
```

```toml
# config.toml — the subscriber table lives in PostgreSQL instead
[module.auth_db]
driver   = "postgres"
host     = "db.example.com"
database = "kamailio"
username = "kamailio"
password = "s3cret"
```

```elixir
# in a registrar scenario — see apps/kelixip/scripts/registrar.exs
case Kelix.Mod.AuthDb.authenticate(req, sip_ctx.domain, identity: :to) do
  {:ok, identity} ->
    # Keeps the first authorized AOR pinned to this dialog across refreshes.
    sip_ctx = remember_registration_aor(sip_ctx, identity)
    goto save_registration, "REGISTER auth OK"

  {:requireauth, stale} -> ...                          # the script builds the 401
  {:reject, code, reason} -> ...
end
```

```elixir
# in a call scenario — see apps/kelixip/scripts/direct-call-with-auth.exs
state authenticate_caller do
  AuthDb.SBB.authenticate()

  on_events do
    {:auth, :authenticated, %{user: user}} ->
      goto place_call, "INVITE authenticated as #{user}"

    {:auth, :cancelled, _} ->
      scenario_success("caller cancelled the challenged call")

    {:auth, :caller_gone, %{reason: reason}} ->
      scenario_success("caller gave up: #{inspect(reason)}")

    {:auth, :timeout, _} ->
      scenario_success("no credentials came back")

    {:auth, :refused, %{attempts: attempts}} ->
      scenario_success("gave up after #{attempts} refused attempts")
  end
end
```

The reference call script is
[`apps/kelixip/scripts/direct-call-with-auth.exs`](../../../apps/kelixip/scripts/direct-call-with-auth.exs)
(`direct-call.exs` plus one state that authenticates the caller); it is covered
by `apps/kelix_modules/test/direct_call_auth_script_test.exs`, and the block
itself by `apps/kelix_modules/test/auth_sbb_test.exs` — both inject the
subscriber table as a function instead of a database.

See the credential-gated live test
(`apps/kelixip/test/auth_db_live_test.exs`) for a full DB → verdict example.
