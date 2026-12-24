# Installation

## Prerequisites

- **Alma Linux 9** (RPM) or **Ubuntu / Debian** (deb), x86_64 or aarch64. The release
  embeds its own ERTS — no system Erlang/Elixir required.
- A database only if you load [`auth_db`](modules/auth_db.md) (MariaDB/MySQL).

Each package is built for one distribution release: its embedded runtime is native
code, and the dependencies name that release's libraries. An RPM is `.el9`, a deb is
for the Ubuntu/Debian release it was built on.

## Packages

kelixip is shipped as a **core** release plus **one package per module**, so a
deployment installs only what it uses — the core itself implements no SIP function.

| Package | Contents |
|---|---|
| `kelixip` | the server + `kelictl` + the systemd unit + `/etc/kelixip` |
| `kelixip-mod-registrar` | the [registrar](modules/registrar.md) / user-location module |
| `kelixip-mod-auth_db` (RPM)<br>`kelixip-mod-auth-db` (deb) | the [database authentication](modules/auth_db.md) module |
| `kelixip-mod-mcu` | the [conference mixer](modules/mcu.md) — the one module that also needs a **reachable media server** |
| `kelixip-mod-presence` | the [presence](modules/presence.md) collection |
| `kelixip-mod-mcu_presence` (RPM)<br>`kelixip-mod-mcu-presence` (deb) | [conference rooms as presentities](modules/mcu_presence.md) — requires `kelixip-mod-mcu` and `kelixip-mod-presence` |
| `kelixip-mod-queue` | [call queues (ACD)](modules/queue.md) — requires `kelixip-mod-registrar`, `kelixip-mod-presence` and `kelixip-mod-dialog_state` |
| `kelixip-mod-queuemetrics` | [QueueMetrics export](modules/queuemetrics.md) — requires `kelixip-mod-queue` |

```bash
# Alma Linux 9
dnf install kelixip kelixip-mod-registrar kelixip-mod-auth_db kelixip-mod-mcu
rpm -ivh kelixip-*.rpm                     # or, from the built files

# Ubuntu / Debian
apt install kelixip kelixip-mod-registrar kelixip-mod-auth-db kelixip-mod-mcu
apt install ./kelixip_*.deb ./kelixip-mod-registrar_*.deb   # from the built files
```

> Each module package carries its own document under `/usr/share/doc/<package>/`, so
> a host documents what it can actually do: `kelixip-mod-mcu` ships `mcu.md` (the
> block key by key, the control surface) and `mcu_module_guide.md` (operating and
> debugging a conference).

> The module's **registered name is `auth_db`** on both — the config block is
> `[module.auth_db]` everywhere. Only the deb *package* name differs, because a Debian
> package name may not contain an underscore.
>
> From files, prefer `apt install ./file.deb` over `dpkg -i`: apt pulls the library
> dependencies, `dpkg` only reports them missing.

A domain that enables a function whose module is not installed is a **config error
caught at load time** — it is not a runtime surprise. Installing a module later is a
package install plus `kelictl module reload <name>`; no restart.

Building the packages yourself — build-host toolchain included:
[BUILD.md § Building the RPM packages](../../BUILD.md#building-the-rpm-packages-alma-linux-9)
and [§ Building the deb packages](../../BUILD.md#building-the-deb-packages-ubuntu--debian).

## Filesystem layout (FHS, §12)

| Path | Contents |
|---|---|
| `/etc/kelixip/config.toml` | Infrastructure config (kept on upgrade, 0640 `root:kelixip`) |
| `/var/lib/kelixip/domains.toml` | Domains + dial-plan + registrar block (0640 `kelixip:kelixip`). Created by the package, never overwritten |
| `/usr/share/doc/kelixip/domains.toml.example` | The commented example of every `domains.toml` block |
| `/etc/kelixip/tls/` | Listener certificates (0750 `root:kelixip`) |
| `/etc/sysconfig/kelixip` (RPM)<br>`/etc/default/kelixip` (deb) | Node name, cookie and the two TOML paths (kept on upgrade) |
| `/usr/share/kelixip/` | Scenario scripts (`script_dir`). The core ships the ones it can run on its own; `mcu.exs` and `mcu_adhoc.exs` come with `kelixip-mod-mcu`, since every conference verb they call is that module's |
| `/usr/lib/kelixip/` | The release itself (embedded ERTS) |
| `/usr/lib/kelixip/modules/` | Loadable modules (`module_dir`, **root-owned**) |
| `/usr/sbin/kelictl` | Admin CLI (a command inside the release) |
| `/usr/sbin/kelixip` | The release's own control script (`start`, `rpc`, …) |
| `/usr/share/bash-completion/completions/kelictl` | Shell completion for the CLI ([administration](administration.md#shell-completion)); inert without the `bash-completion` package |
| `/usr/share/kelixip/fail2ban/` | The fail2ban filters (`filter.d/`) and the jail example (`jail.d/`), to link into `/etc/fail2ban` ([running](running.md#fail2ban)) |
| `/etc/logrotate.d/kelixip` | Weekly rotation of the security log (kept on upgrade) |
| `/var/lib/kelixip/`, `/var/log/kelixip/` | Mutable state; the security incident log (`[security] log_file`), and logs when stdout is redirected |

`module_dir` is root-owned and **not writable by the service** on purpose: loading
a `.beam` is executing code.

## System user & service

The package creates an unprivileged `kelixip` system user and a systemd unit; the
service runs as that user, with `CAP_NET_BIND_SERVICE` as its only privilege (so a
`[[listen]]` entry may ask for port 443).

The install **enables the unit but does not start it**: the shipped `config.toml` is a
template that binds 5060 and serves no domain. Go through it first, then:

```bash
systemctl enable --now kelixip
systemctl status kelixip
```

Everything an admin needs to override lives in the **environment file** —
`/etc/sysconfig/kelixip` on Alma Linux, `/etc/default/kelixip` on Ubuntu/Debian, and
never in the unit, which the package replaces on upgrade:

| Variable | Default | Meaning |
|---|---|---|
| `RELEASE_NODE` | `kelixip@127.0.0.1` | Erlang node name. **Must match `server.node_name`** in config.toml |
| `KELIXIP_CONFIG` / `KELIXIP_DOMAINS` | the two FHS paths | Where the TOML files are read from |
| `RELEASE_COOKIE` | *(unset)* | Only to share one cookie across a cluster — see below |

`kelictl` reads the same file, so it targets the node the service actually runs;
changing `RELEASE_NODE` in one place is enough.

> **The distribution cookie is generated per installation.** It is the credential
> `kelictl` authenticates with, so no fixed cookie ships in the package: the
> post-install script generates `/usr/lib/kelixip/releases/COOKIE` from `/dev/urandom`
> (0640 `root:kelixip`), keeps it across upgrades and removes it on erase.

### SELinux (Alma Linux)

Alma Linux 9 runs SELinux **Enforcing**, and the release lives under `/usr/lib`,
where every file is labelled `lib_t`. That label is the entry point of no domain:
systemd execs `bin/kelixip` and the BEAM stays in systemd's own `init_t` domain,
where the Erlang distribution may not bind its listen socket. The node then exits
during boot:

```
Protocol 'inet_tcp': register/listen error: eacces
```

The post-install script labels the two launcher directories `bin_t`, which is what
`init_t` transitions to `unconfined_service_t` from (it needs
`policycoreutils-python-utils`, a package dependency):

```bash
semanage fcontext -a -t bin_t "/usr/lib/kelixip/bin(/.*)?"
semanage fcontext -a -t bin_t "/usr/lib/kelixip/erts-[^/]+/bin(/.*)?"
restorecon -R /usr/lib/kelixip/bin /usr/lib/kelixip/erts-*/bin
```

Those two directories only — the ERTS shared objects stay `lib_t`. Check the domain
the service actually got:

```bash
ps -eZ | grep beam.smp        # expect unconfined_service_t
```

`unconfined_service_t` is unrestricted, so **nothing else needs an SELinux rule**:
what the service may read and write is decided by the POSIX modes of the layout
table above — the scenario scripts (0644), the logs and the state directory (0750
`kelixip:kelixip`), the TOML files and the environment file (`root:kelixip`, group
readable), the cookie (0640 `root:kelixip`). `kelictl` needs no rule of its own
(see [administration](administration.md#administration-with-kelictl)).

A host that is `Permissive` or has SELinux disabled needs none of this. The
labelling is applied anyway, and costs nothing.

### Upgrades

`config.toml` and the environment file are **kept**: your version
survives the upgrade and the packaged one lands next to it — as `*.rpmnew` on the RPM
(`%config(noreplace)`), as `*.dpkg-dist` on the deb (a `conffile`; an interactive
`dpkg` may ask instead). Worth diffing either way, since new keys show up there first.

`/var/lib/kelixip/domains.toml` is not part of the payload. The package creates it
when it does not exist, and never touches it afterwards:

- on an upgrade from a package that installed `/etc/kelixip/domains.toml`, it is a
  copy of that file, comments included. The package manager then removes the old
  file. If you had edited it, it stays as `domains.toml.rpmsave` (RPM) or
  `domains.toml.dpkg-bak` (deb). Edit the copy in `/var/lib/kelixip` from now on;
- on a fresh install, it holds a header and no domain.

An environment file that still says `KELIXIP_DOMAINS=/etc/kelixip/domains.toml` is
updated to the new path. Any other value is left as it is.

The domains live under `/var/lib`. A backup that covers `/etc/kelixip` must also
cover `/var/lib/kelixip/domains.toml`.

On the RPM, the scenario scripts of `/usr/share/kelixip/` are kept the same way: a
script you edited stays as you left it, and the packaged version lands next to it as
`*.rpmnew`. That includes the fixes it carries, so diff it and merge by hand, then
`kelictl reload-script <name>`. An unedited script is replaced as usual.
The unit is restarted by the upgrade, which drains in-progress scenarios first.

After an upgrade, check the `version:` line of `kelictl status`. It is the version of
the code the node is **running**, read from the release it booted on. `rpm -q` answers
for the payload on disk, which is not the same fact: a node that was not restarted, or
an install that silently kept an older payload, shows the older version here.

Removing the package stops the service and drops the generated cookie. On the deb, a
plain `apt remove` keeps `/var/lib/kelixip` and `/var/log/kelixip`; `apt purge` removes
them, `domains.toml` included, along with the configuration. The `kelixip` system user is left in place on
purpose — files elsewhere may still belong to it.

## Configuration

kelixip reads **two TOML files**, deliberately split by lifecycle:

| File | Holds | Reload |
|---|---|---|
| `config.toml` | Infrastructure: `[server]`, `[log]`, listeners, media pool, most `[module.*]` blocks, control API, metrics | **Restart only** |
| `domains.toml` | The served domains, their dial-plan and the `[module.registrar]` block | **Hot** — `kelictl domain reload-all` (atomic: one bad value and the whole reload is rejected, the running config untouched) |

Their paths come from `KELIXIP_CONFIG` / `KELIXIP_DOMAINS` (see
[running.md](running.md)). Both files are validated at boot: **any error aborts
the start** with the reason on stderr, rather than running half-configured.
Unknown keys are rejected too — a typo must not silently fall back to a default.

### config.toml

#### `[server]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `node_name` | string | `kelixip@127.0.0.1` | Erlang node name (`kelictl` reaches the node with it) |
| `script_dir` | string | `/usr/share/kelixip` | Where scenario scripts are resolved from |
| `module_dir` | string | `/usr/lib/kelixip/modules` | Where module `.beam` files are loaded from |
| `user_agent` | string | `Kelixip/1.6.4` | `User-Agent` / `Server` header value |
| `max_calls` | int > 0 | *unlimited* | Node-wide concurrent-instance cap; beyond it, new requests get `503` |
| `max_message_size` | int > 0 | `64000` | Biggest inbound SIP message, in bytes. A memory bound, not a protocol one: keep it well above a WebRTC offer, which weighs about 13 kB. Beyond it a request is answered `513 Message too large`; a response or an ACK, which are never answered, is dropped with a log line. On **TCP and TLS** the bound also applies to what the framing layer accumulates — an announced `Content-Length` past it, or a header block that never ends — and there the connection is **closed** after the answer: refusing means not reading the octets `Content-Length` announced, so no later point in the stream is a message boundary any more. An unusable `Content-Length` is answered `400 Bad request`, then closed the same way. On **WS and WSS**, the same bound is passed to `socket2`: an oversized frame is refused before its payload is read, and the sum of fragments is bounded before the complete message is delivered. The connection is closed with WebSocket code `1009` (`message_too_big`), rather than answered with a SIP `513` |

#### `[log]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `target` | `stdout` \| `syslog` | `stdout` | `syslog` adds an RFC 3164 sink over the local `/dev/log` socket (journald and rsyslog both listen there). It **adds** a sink: stdout stays live, since systemd captures it |
| `facility` | `kern`, `user`, `daemon`, `local0`…`local7`, … | `local0` | Syslog facility. Validated against the RFC 3164 list; unused while `target = "stdout"` |
| `level` | `debug` \| `info` \| `warning` \| `error` | `info` | Also changeable at runtime with `kelictl log-level` |

#### `[security]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `log_file` | path | *none* | Where the security incident lines go, one per line, UTC timestamp first — the file the shipped fail2ban filters read ([running.md](running.md#fail2ban)). The same lines always go to the journal as warnings; absent, that copy is all there is. The packaged `config.toml` sets `/var/log/kelixip/security.log`, rotated by `/etc/logrotate.d/kelixip` |
| `ignore` | list of `auth-failure`, `invalid-domain`, `invalid-packet`, `transport-error`, `api-auth` | `[]` | Incident types dropped on arrival, written nowhere. For a UA whose messages the parser refuses: `["invalid-packet"]` keeps the other jails working |

#### `[[listen]]` — one entry per inbound socket

| Key | Type | Required | Meaning |
|---|---|---|---|
| `proto` | `udp` \| `tcp` \| `tls` \| `wss` | **yes** | Transport |
| `addr` | IP address | no | Bound address, IPv4 or IPv6; it is what gives the listener its family. `0.0.0.0` = every IPv4 interface, `::` = every IPv6 one. **Absent** = both families, one socket each |
| `port` | int > 0 | **yes** | Bind port |
| `cert` / `key` | path | **yes for `tls`/`wss`** | Per-listener PEM cert and key. **Forbidden** on `udp`/`tcp` |
| `tag` | `public` \| `internal` | no (`public`) | Which side of the network this listener sits on |
| `networks` | list of CIDRs | no | The networks that define that side. When present it **replaces** the automatic detection |
| `advertise` | IP | no | The **public face** of `addr` (1:1 NAT). Same family, and an explicit `addr` is required |

```toml
[[listen]]
proto = "udp"
addr  = "0.0.0.0"
port  = 5060

[[listen]]
proto = "wss"
addr  = "0.0.0.0"
port  = 8443
cert  = "/etc/pki/kelixip/fullchain.pem"
key   = "/etc/pki/kelixip/privkey.pem"
```

> A listener that cannot bind (port busy, unreadable cert) **aborts the boot** —
> a half-deaf server is worse than a failed start.
>
> The service reads `cert` and `key` as the unprivileged `kelixip` user, so a key
> installed 0600 `root:root` aborts that boot. Give the group the read right:
> `chown root:kelixip key.pem && chmod 0640 key.pem`. `/etc/kelixip/tls/` is
> already 0750 `root:kelixip` for that purpose.
>
> UDP is **one socket per family**: a datagram only leaves through a socket of
> its destination's family. A second `udp` entry of a family already bound is
> ignored with a warning. An explicit `addr` binds that address and is what is
> advertised in the Via and the Contact; without one the socket binds every
> interface of that family and advertises the first local address it finds.
>
> An IPv6 listener names an explicit address:
>
> ```toml
> [[listen]]
> proto = "udp"
> addr  = "2001:db8::1"
> port  = 5060
> ```
>
> One family per node for now, and it is the `udp` block that states it: an
> outbound leg resolves a name in the family of that block's `addr`. So an IPv6
> node names an IPv6 address there, and a node whose only IPv6 listener is tcp,
> tls or wss still dials IPv4 first.
>
> TCP, TLS and WSS connections count against the listener quota **from accept**,
> including handshakes. TLS/WSS handshakes default to 10 s; reliable inbound
> connections have an absolute 60 s pre-authentication deadline that traffic
> cannot extend and only a successful digest disarms. The framework application
> environment keys are `:tcp_preauth_timeout`, `:tls_preauth_timeout`,
> `:wss_preauth_timeout`, `:tls_handshake_timeout` and
> `:wss_handshake_timeout` (milliseconds). They are **not new `config.toml` keys**
> in this release. Set a pre-auth timeout to `0` or `:infinity` only for an
> intentionally open trunk; when both values are finite, the handshake timeout
> must not exceed it. See [DESIGN-SIPSTACK.md](../design/DESIGN-SIPSTACK.md#34-listeners)
> for the accept, ownership and error-cleanup model.

#### `[module.<name>]` — loadable modules

One block per module to load. The block name is the module's registered name;
the code is `Kelix.Mod.<Camelized name>` unless an explicit `module = "..."` key
says otherwise. **No module ships inside the core release** — its `.beam` must be
installed in `module_dir`, or the block is logged and skipped.

Every module accepts `call_timeout_ms` (facade call bound, default 5000). See
[modules/](modules/README.md) for the rest; the two provided ones:

```toml
[module.auth_db]                    # docs: modules/auth_db.md
host          = "db.example.com"
port          = 3306
database      = "kamailio"
username      = "kamailio"
password      = "secret"
table         = "subscriber"
user_column   = "username"
domain_column = "domain"
ha1_column    = "ha1"               # ha1 = H(user:realm:pw); ha1b = H(user@domain:realm:pw)
password_hash = "md5"               # md5 | sha256

pool_size          = 4              # DB connections; 1 serialises every REGISTER
connect_timeout_ms = 5000
ssl                = true           # TLS is tried first anyway
ssl_verify         = true           # certificate + hostname; false is an insecure opt-out
ssl_ca_cert_file   = ""             # private CA only; empty uses the Certifi public bundle
```

> `ha1` vs `ha1b` must match how your UAs authenticate: `ha1` when they send a
> bare username, `ha1b` when they send `user@domain`. Both are supported — the
> subscriber row is always looked up on the bare user.
>
> `password_hash` is **authoritative**: it is the algorithm advertised in the
> challenge (`MD5` / `SHA-256`) and the only one accepted back, because the
> stored HA1 was salted with that hash and no other. A client offering anything
> else is re-challenged.

`[module.registrar]` lives in **`domains.toml`**, not here (see below).

#### `[database]` — defaults for the SQL modules

Where the SQL server is and how to reach it, inherited key by key by every
module that keeps data in SQL (`auth_db`, `silo`). A key set in the module's own
block wins. Optional; absent, each module block says everything itself.

| Key | Type | Meaning |
|---|---|---|
| `driver` | `mysql` \| `postgres` | SQL engine |
| `host` | string | Database host |
| `port` | 1..65535 | Database port |
| `ssl` | bool | `false` asks for cleartext outright and needs the insecure flag below |
| `ssl_verify` | bool | `true` by default: verify the chain and DNS hostname/IP SAN; `false` is an explicit encrypted-but-unverified exception |
| `ssl_ca_cert_file` | path | Private CA that replaces the Certifi public bundle; never unioned with it |
| `allow_insecure_db_connection` | bool | Accept cleartext only after an explicit TLS refusal; never disables `ssl_verify` |
| `connect_timeout_ms` | integer, > 0 | Upper bound on establishing one connection |

With no private CA, SQL TLS trusts the Certifi bundle shipped with the release and
checks the database hostname. An IP literal disables SNI and is checked against an
`iPAddress` SAN explicitly. Automatic cleartext fallback requires both the
insecure flag and an explicit `server_does_not_support_ssl` / `ssl not available`
answer; CA, hostname and indeterminate errors never downgrade the connection.

`database`, `username` and `password` are refused here: every module connects
with an account of its own. `pool_size` is refused too — it sizes one module's
load. See [auth_db.md](modules/auth_db.md#parameters) for how the transport is
negotiated.

#### `[mediaserver]` — the node's media settings

| Key | Type | Default | Meaning |
|---|---|---|---|
| `video_bitrate` | integer > 0 | `1500` | Video bitrate in kbps: what a video leg is encoded at, and the cap on the `b=AS:` this node answers with. The offered value wins when it is lower |

One bitrate for both media paths. A point-to-point call and a conference encode
video the same way, so the value is stated once here rather than per media server:
every pool entry gets it, and `[module.mcu] video_bitrate` overrides it for
conferences only.

```toml
[mediaserver]
video_bitrate = 2500
```

#### `[mediaserver.pool.<name>]` — the media servers

**The single place a media server is declared.** Point-to-point calls get one
per call (round-robin over the healthy, enabled entries; the router injects the
chosen one), and the `mcu` module opens one control channel per `mendooze` entry
and picks one per conference — a conference then stays on it for its life.

A malformed entry **aborts the boot**: a media server that silently failed to
load is a node that answers `503` to every call.

| Key | Type | Meaning |
|---|---|---|
| `module` | string, required | Adapter: `mendooze`, `mockup`, or a `MediaServer.Behaviour` module. Only `mendooze` entries are usable for conferences |
| `url` | string, required | Passed to the adapter's `connect/1`, e.g. `http://mcu1:8080`. An IPv6 address goes **in brackets**: `http://[fd00::12]:8080` |
| `enabled` | bool (default `true`) | Toggle without a restart (`kelictl mediaserver enable\|disable <name>`; `kelictl mediaserver list` shows the pool). Disabling stops **new** calls and conferences landing there; live ones stay |

> No media address here. The address a media server announces in the SDP (`c=`
> line and ICE candidates) is the server's own setting — `mediaserver --public-ip`,
> **mandatory behind a NAT** — and it reports it to kelixip on each
> `StartReceiving`. A media server too old to report it gets its calls refused
> with `500` rather than answered with a guessed address.

**IPv6.** Two facts about the media server, both of which bite at boot rather
than during a call:

- a server whose only public address is IPv6 needs `--default-profile publicv6`.
  The historical default is `publicv4`, and a default profile that is
  unavailable makes the media server refuse to start — deliberately, with the
  reason on stdout;
- `--internal-ip` restricts the XML-RPC control interface to the internal
  address, so the `url` above must then name that address rather than a public
  one or a loopback. With both an internal v4 and an internal v6, that interface
  listens on the **v4** one.

Without `--internal-ip` the control interface answers both families on one
socket, so nothing needs configuring for a v4 and a v6 controller to reach the
same server. A conference then asks for the profile matching each caller's own
family, per leg, and a call whose family the server does not carry is refused
rather than answered with an unreachable address.

```toml
[mediaserver.pool.mcu1]
module = "mendooze"
url    = "http://mcu1.example.com:8080"

[mediaserver.pool.mcu2]
module  = "mendooze"
url     = "http://mcu2.example.com:8080"
enabled = false
```

#### `[control_api]` — the REST admin frontal

Absent ⇒ **disabled**. Present ⇒ enabled by default. See
[rest-api.md](rest-api.md).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | |
| `addr` | IP | `127.0.0.1` | Loopback by default — do not expose it without `mtls` |
| `port` | 1..65535 | `8090` | |
| `auth` | `token` \| `mtls` \| `none` | `token` | |
| `token` | string | — | **Required** for `auth = "token"` |
| `cert` / `key` / `cacert` | path | — | **Required** for `auth = "mtls"`, **forbidden** otherwise |

#### `[metrics]` — Prometheus `/metrics` + `/health`

Absent ⇒ **disabled**. No auth: bind it to loopback and let a local Prometheus
scrape it.

| Key | Type | Default |
|---|---|---|
| `enabled` | bool | `true` |
| `addr` | IP | `127.0.0.1` |
| `port` | 1..65535 | `9095` |

#### `[debug]` — journals of live scenarios

How long, how many, and how much of the journals `kelictl debug <id> on`
produces are kept. They are held in memory only; a restart loses them. See
[administration.md](administration.md#the-journal-of-a-live-scenario).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `trace_retention` | seconds, > 0 | `3600` | How long a journal is kept after it is written |
| `max_traces` | integer, > 0 | `100` | How many are kept; the oldest is dropped to make room |
| `max_trace_bytes` | bytes, > 0 | `1048576` | How much SIP message text one journal keeps; past it, the journal is cut |

#### `[session_timer]` — RFC 4028 session timers

Absent ⇒ **enabled**, with the defaults below. Every call leg negotiates a
session timer with its own peer: the two legs of a relayed call are timed
independently, and nothing about one leg's timer is passed to the other. A leg
whose peer stops refreshing — or stops answering this node's refreshes — is hung
up with `Reason: SIP ;cause=408 ;text="Session Timer Expired"`, and the script
receives `{:bridge, :session_expired, %{leg: :caller | :callee}}` (or
`{:dialog_terminated, _, :session_expired}` outside `bridge()`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | `false`: no `Session-Expires` is stated or accepted, no peer is held to a refresh |
| `expires` | seconds, ≥ `min_se` | `1800` | The interval asked for, and the largest one accepted |
| `min_se` | seconds, ≥ 90 | `90` | The smallest interval accepted; a request asking for less is answered `422` |
| `refresher` | `local` \| `remote` | `local` | Who refreshes when the peer leaves the choice. `local`: this node sends an `UPDATE` every `expires`/2 on each leg, so a call does not depend on a browser's timers |

A peer that names the refresher keeps its choice. A peer that does not support
session timers is refreshed by this node. A peer that does not accept `UPDATE`
is refreshed with a re-INVITE carrying the last SDP sent to it, unchanged.

```toml
[session_timer]
expires = 600
```

##### `tag` and `networks` — the side of the network

Two uses: announcing the right media address for the side the correspondent is
on, and knowing which side that is.

An `internal` listener **defines** the internal network. By default, by the
subnet of the interface carrying its `addr`: `:inet.getifaddrs/0` returns the
mask next to the address, so there is nothing to read in the routing table and no
default gateway to set aside — it does not appear there.

`networks` overrides that detection and **replaces** it. Two cases need it:

- an internal network reached through a router, so attached to no interface;
- an interface carrying a /16 while the internal network is a /24. A detection
  you can only add to is a detection you cannot correct.

An `internal` listener with **neither** `addr` nor `networks` is refused: it sits
on every subnet, so it defines none, and reading it as "everything is internal"
would silently empty the public side.

```toml
[[listen]]
proto    = "udp"
addr     = "10.20.0.5"
port     = 5060
tag      = "internal"
#networks = ["10.20.0.0/24", "10.30.0.0/24"]
```

Any address falling in none of those networks is `public`. A node with no
`internal` listener has one side, and it is the public one.

##### `advertise` — one interface, two faces (1:1 NAT)

A VM binds a private address and is reached at a public one. The operator knows
that address — an AWS EIP does not move — and nothing on the machine can derive
it, hence a key rather than a discovery.

```toml
[[listen]]
proto     = "udp"
addr      = "10.0.0.5"
port      = 5060
advertise = "203.0.113.9"
tag       = "internal"      # 10.0.0.0/8 becomes the internal network
```

**This is not a flat substitution.** The same interface serves both sides: a UA
on the private network and a UA on the Internet arrive on the same socket, since
the NAT rewrote the destination. Each must therefore see the face it can reach:

| the peer is… | what it receives in the Via, the Contact and the SDP |
|---|---|
| `public` (outside the internal networks) | `203.0.113.9` |
| `internal` | `10.0.0.5` |
| of an unknown address | `203.0.113.9` — a NATed node serves mostly the outside |

A peer's side is read off **its** address, against the networks declared by the
`internal` listeners (see `tag` above). With no internal network declared, every
peer is public and `advertise` behaves as a plain substitution.

The socket still binds `addr`, and the transport keeps reporting the address it
really binds: the substitution happens at **publication** time.

Constraints, both refused at boot:

- **an explicit `addr` is required.** `advertise` names the public face of **one**
  address; a wildcard listener covers every interface of its family and the
  substitution would have no key to hang on.
- **the same family as `addr`.** A Via and a Contact carrying the other family
  name an address no peer of that listener can call back, and the failure would
  look like a routing problem.

The media itself is not substituted by kelixip: the mediaserver does it, from its
own profiles. For this topology:

```
OPTIONS="--public-ip 10.0.0.5 --nat 203.0.113.9 --internal-ip 10.0.0.5"
```

> ⚠️ As soon as an `--internal-ip` is given, the mediaserver's XML-RPC control API
> only answers on the internal address. The `[mediaserver.pool.*]` entries must
> then aim at `10.0.0.5`, not at the loopback.

No STUN discovery. It would add a network dependency at boot and a failure mode,
for no information this key does not already carry — and the mediaserver made the
same choice with `--public-ip`.

#### `[tls]` — the outbound leg

Applies to the TLS and WSS connections the node **dials**, never to the ones it
receives: the inbound side is the `cert` and `key` of a `[[listen]]`.

| Key | Type | Default | |
|---|---|---|---|
| `verify` | bool | `true` | Verify the called peer's certificate **and reference identity**; `false` is an explicit insecure exception |
| `ca` | path | — | Trust this private authority only; absent, the Certifi public bundle is used |
| `cert` | path | — | Client certificate presented when a called peer asks for one (mutual TLS) |
| `key` | path | — | Private key of `cert` |

Verification is the secure default. A named `ca` replaces the public bundle; the
two are never unioned. Setting `verify = false` disables both chain and hostname
verification and is logged as an insecure exception when the configuration is
applied. In particular, an upgrade that retains the old `false` default must be
migrated to `true` (and to `ca` for a private interconnect), not silently kept.

**Keep both directions verified.** A server demanding a client certificate while
its own outbound client verifies none protects nothing: the mutual guarantee is
worth what its weakest direction is worth.

The reference identity is the **next hop**: the outbound proxy domain when one is
configured, otherwise the original SIP domain (RFC 5922 §7.2), not the address DNS
returned. DNS remains a DNS identity after resolution. `tls_identity_source`
keeps the direct/global-proxy/per-peer-proxy/SRV provenance through B2BUA and
in-dialog copies; an SRV
target never replaces the service identity. Flow reuse includes this identity,
the verification policy and a fingerprint of the CA contents, so a handshake for
another name, policy or rotated trust store cannot be reused. A target named by
an IP literal has no DNS SNI; its certificate must carry that address in an
`iPAddress` SAN. WSS keeps a DNS destination for its HTTP `Host` and refuses an
IP tuple paired with a DNS identity.

`cert` and `key` go together. Without them the node presents no certificate,
and a peer that demands one closes the connection: Microsoft Teams Direct Routing
is such a peer. `cert` holds the certificate **followed by its intermediate
authorities**. The node sends the chain that file contains, and a peer that knows
only the root refuses a certificate whose intermediate is missing. The certificate
of a `tls` `[[listen]]` usually fits, since it is the one the same peer checks when
it calls us.

A `ca`, `cert` or `key` that cannot be read fails the boot. That is deliberate: otherwise every
outbound call fails at the handshake, with a TLS alert saying nothing about the
wrong path.

### domains.toml

The node reads `/var/lib/kelixip/domains.toml`. Every block below is in the
commented example `/usr/share/doc/kelixip/domains.toml.example`.

#### `[[domain]]` — one entry per served domain

| Key | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | **yes** | Nominal domain name. **This is also the digest `realm`** |
| `aliases` | list of strings | no | Other hosts routed to this domain (case-insensitive). An entry written `*.suffix` routes **every** host below that suffix. A name/alias used twice rejects the file |
| `max_calls` | int > 0 | no | Per-domain concurrent-instance cap (`503` beyond). An OPTIONS served by a script counts in it like a call |

A request is routed by its R-URI host (falling back to the `To` host); no match
⇒ `404`. Then the method selects the **function** — `REGISTER` → `registrar`,
`INVITE` → `calls`, `SUBSCRIBE`/`PUBLISH` → `presence`, an out-of-dialog
`MESSAGE` → `chat` — and a function with no block on that domain is **not
enabled** ⇒ `405`.

For presence there is one more step: the request's `Event` header selects which
`[[domain.presence]]` block serves it, and a package the domain declares none for
is answered `489 Bad Event` — before any script runs, and carrying `Allow-Events`
with the packages it does serve.


##### Wildcard aliases

An alias written `*.suffix` routes every host ending in `.suffix`, at any depth:

```toml
[[domain]]
name    = "umbrella.com"
aliases = ["*.umbrella.out"]
```

`umbrella.com`,`a.umbrella.com`, `a.b.umbrella.com` and `srv.dc.eu.umbrella.com` are all served by `umbrella.com`.
`notumbrella.com` does not match.

A wildcard can be overriden by other domain declarations

* a literal `name` or alias always match beats a wildcard. ex: `a.umbrella.com` as a domain or in an alias, it will
  take precedence.

* another wildcard with a longer suffix. Ex: `*.dc.umbrella.com` declared as an alias in another domain would take precedence
  over `*.umbrella.out`.

The following declarations are rejected: 

A `*` anywhere else — `*`, `gw.*`, `a.*.b` — is refused. It is a typo, and
serving the traffic it would attract is worse than refusing to boot.

One consequence to weigh before enabling `registrar` on a wildcard domain: an
alias folds to the nominal name, so `alice@a.umbrella.com` and `alice@b.umbrella.com` are
**one** registration (`alice@umbrella.com`), and the digest `realm` is `umbreall.com` for
both. That is the intent for a gateway; but it is not what a multi-tenant
deployment wants.

#### `[domain.registrar]`

Presence of the block = the function is enabled.

| Key | Type | Required | Meaning |
|---|---|---|---|
| `script` | string | **yes** | Scenario script, resolved under `script_dir` (keep the `.exs`). A script may declare `config uses_modules: [:registrar, :auth_db]`, and is then refused at load if one is not loaded |
| `default_expires` | int > 0 | no | Overrides `[module.registrar].default_expires` **for this domain** |
| `min_expires` | int > 0 | no | Overrides `[module.registrar].min_expires` **for this domain** |
| `keepalive_period` | int > 0 | no | *Accepted and validated, but **not applied yet** — server-initiated OPTIONS keepalive towards registered UAs is not implemented (the framework's keepalive is outbound-only).* |

#### `[[domain.presence]]` — one block per event package

An **array** of tables: one block per event package the domain serves, and the
package is the key.

```toml
  [[domain.presence]]
  event-package = "presence"
  subscribe     = "presence-subscribe.exs"
  publish       = "presence-publish.exs"
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `event-package` | string | **yes** | Matched against the request's `Event`, case-insensitively. Two blocks claiming one package reject the file |
| `subscribe` | string, or rules | **yes** | Scenario script serving `SUBSCRIBE` for this package, or `[[domain.presence.subscribe]]` rules (below) |
| `publish` | string | no | Scenario script serving `PUBLISH`; absent ⇒ a `PUBLISH` for this package is answered `405` |

`SUBSCRIBE` can be routed on the R-URI user part, exactly as `[[domain.call]]`
routes an INVITE: each `[[domain.presence.subscribe]]` rule has a `pattern` (or
`default = true`, last) and a `script`, and the first match wins. A `SUBSCRIBE`
matching no rule is answered `404`. `subscribe = "script.exs"` is the same as a
single `default = true` rule.

```toml
  [[domain.presence]]
  event-package = "presence"
  publish       = "presence-publish.exs"

    [[domain.presence.subscribe]]
    pattern = "rls"                      # a resource list (RFC 4662)
    script  = "presence-rls.exs"

    [[domain.presence.subscribe]]
    pattern = "9XXX"                     # conference rooms
    script  = "conf-subscribe.exs"

    [[domain.presence.subscribe]]
    default = true
    script  = "presence-subscribe.exs"
```

The rules route `SUBSCRIBE` only: a `PUBLISH` always reaches `publish`.

Every script goes through the load-time contract check, so a missing `publish`
script is caught by `kelictl domain reload-all` rather than by the first PUBLISH.

The expiry bounds of a subscription belong to the event package, so there is no
key for them here.

Upgrading from a single `[domain.presence]` table: it is refused with a message
naming the new form. Replace it with the block above.

#### `[[domain.call]]` — the dial-plan (`calls`)

Ordered, **first match wins**, on the R-URI user-part. Each rule needs a
`script` plus either a `pattern` or `default = true`; the catch-all must be
**last**. No rule matches ⇒ `404`.

Pattern syntax (Asterisk-style, matching the **whole** user-part):

| Symbol | Matches |
|---|---|
| `X` | one digit `0-9` |
| `Z` | one digit `1-9` |
| `N` | one digit `2-9` |
| `[13-6]` | one character in the set/range |
| `.` | one or more of any character |
| `!` | zero or more of any character |
| anything else | itself, literally |

#### `[[domain.chat]]` — page-mode chat

The dial-plan's shape — ordered, first match wins on the R-URI user-part, a
`pattern` or `default = true`, the catch-all last — for out-of-dialog
`MESSAGE` requests (RFC 3428). No rule matches ⇒ `404`.

```toml
  [[domain.chat]]
  default      = true
  script       = "p2p-chat.exs"
  idle_timeout = 300
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `pattern` / `default` | string / `true` | **one of them** | As in `[[domain.call]]` |
| `script` | string | **yes** | Scenario script serving the conversation |
| `idle_timeout` | int > 0 | no | Seconds of silence that end a conversation (default `300`) |

One instance serves a **conversation**: the MESSAGEs of one sender to one
recipient over one connection. The reference `p2p-chat.exs` authenticates the
first one, relays each to every device of the recipient, and stores what nobody
took ([silo.md](modules/silo.md)); pair it with `registrar-chat.exs` as the
domain's registrar script.

#### `[[domain.options]]` — OPTIONS served by scripts

Without any of these blocks the node answers every out-of-dialog OPTIONS itself:
`200` with its `Allow`, or `503` while it drains. A rule hands the OPTIONS to a
script instead. Three kinds of rule, each with a `script`:

| Rule | Serves |
|---|---|
| `keepalive = true` | an R-URI with **no user-part** (`sip:example.com`): the ping of an upstream proxy or load balancer. At most one per domain, anywhere in the list |
| `pattern = "…"` | an R-URI whose user-part matches, with the `[[domain.call]]` syntax below |
| `default = true` | any other user-part. Must be the last rule |

Ordered, **first match wins**, as for the dial-plan. What the node still answers
itself, whatever the rules say:

- a draining node answers `503` before any script is asked;
- an R-URI host matching no domain gets `200`, not `404`: a load balancer pinging
  an address asks whether the node is up;
- an R-URI with no user-part and no `keepalive` rule gets `200`. The `default`
  rule never serves it: a probe script would answer the load balancer `480`.

A user-part no rule matches is answered `404`.

The script gets the OPTIONS on a dialog of its own. It lasts 32 s after the last
OPTIONS on it, so the re-submission after a `407` reaches the instance that
challenged it. Each instance takes a `max_calls` slot for as long as it lives.

Two reference scripts:

- `options-keepalive.exs` answers `200` with the node's `Allow`, then ends;
- `options-probe-ua.exs` challenges the sender with a `407`, then relays the
  OPTIONS to the registered UA and relays its answer back — `480` when the UA is
  not registered. It needs kelixip-mod-registrar and kelixip-mod-auth_db.

`*` is a literal character in a pattern: `conf-*` matches only `conf-*`. Write
`conf-.` for "`conf-` then at least one character".

#### `[module.registrar]`

The usrloc store's own block. It lives here — not in `config.toml` — so it is
hot-reloadable alongside the domains it serves; a stray copy in `config.toml` is
ignored.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `max_contacts_per_aor` | int > 0 | `10` | Beyond it a new binding is refused with `403` |
| `min_expires` | int > 0 | `60` | Shortest registration granted; a shorter request gets `423` + `Min-Expires` |
| `default_expires` | int > 0 | `3600` | Granted when the request asks for no expiry, **and** the ceiling on what is granted |
| `call_timeout_ms` | int > 0 | `5000` | Facade call bound |

Both expiry bounds are per-domain-overridable in `[domain.registrar]` above.

#### `[module.presence]`

The presence collection (`kelixip-mod-presence`): what is published about each
presentity, who watches it, and the fan-out between them. This block lives in
`config.toml`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `call_timeout_ms` | int > 0 | `5000` | Facade call bound |

Who may watch whom is **not** decided here — the subscribe script decides it. See
[modules/presence.md](modules/presence.md).

#### A complete example

```toml
# /var/lib/kelixip/domains.toml
[[domain]]
name    = "example.com"
aliases = ["sip.example.com", "203.0.113.10"]

  [domain.registrar]
  script = "registrar.exs"

  [[domain.presence]]
  event-package = "presence"        # the Event header selects this block
  subscribe     = "presence-subscribe.exs"
  publish       = "presence-publish.exs"

  [[domain.call]]
  pattern = "0[1-9]XXXXXXXX"        # French landline/mobile
  script  = "national.exs"

  [[domain.call]]
  default = true                    # catch-all, must be last
  script  = "default_call.exs"

  [[domain.options]]
  keepalive = true                  # sip:example.com — the load balancer's ping
  script    = "options-keepalive.exs"

  [[domain.options]]
  default = true                    # sip:bob@example.com — probe the registered UA
  script  = "options-probe-ua.exs"

[module.registrar]
max_contacts_per_aor = 5
min_expires          = 60
```

## Verify

```bash
systemctl status kelixip
kelictl status                            # version, listeners bound, modules loaded, domains version
curl -s http://127.0.0.1:9095/health      # {"status":"ok","live":true,"ready":true}
```

`kelictl status` is the one that tells you whether the install took: it lists the
**bound listeners** and the **modules actually loaded from `module_dir`** — a
`[module.x]` block whose package is missing is logged and skipped, so it shows up
here as an absence, not as an error at the first request.

Next: [running.md](running.md).
