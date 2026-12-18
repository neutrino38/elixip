# Release 1.10.2

2026-12-19 — since 1.10.1 (2026-12-18). Two items: `auth_db` traces the SQL
errors it used to swallow, and the ACD distributes calls to agents registered
behind a third-party SIP proxy.

## auth_db: a failed SQL statement leaves a trace

The registered-accounts commands (the `/users` panel, `kelictl user …`) mapped
any database error to `{:error, :down}` before the audit log, so a failed
`user create` left no trace of the real cause. `Users.query_pool` and
`Kelix.DB.SQL.query`/`transaction` now log the reason and the statement text at
error level.

- **The bound parameters are never logged**: they can carry the HA1, which no
  log may show. Only the reason and the statement text appear.
- The error the command answers is unchanged; this is about what the operator
  sees in the log when a write fails.

## ACD: agents registered behind a third-party SIP proxy

A queue member declared with `ext_proxy1=<slug>` (and optionally
`ext_proxy2=<slug>`, the fallback) is an **external agent**: it is not
registered on this node but behind a `sip-proxy` server of the queue's domain.
Design: [docs/design/acd-proxy-exterieur.md](../design/acd-proxy-exterieur.md).

```
Usager ----> trunk SIP ---> kelixip (ACD) -----> proxy SIP ---> agent
```

```console
$ kelictl sip_servers server.create acd.example.com partner-pbx type=sip-proxy \
    primary_uri=sip:pbx.partner.net ext_domain=partner.net probe_remote_aors=true
$ kelictl queue member add acd.example.com support alice@partner.net ext_proxy1=partner-pbx
```

- **The AOR's domain does not have to be served by this node** — it must be
  covered by the proxy (`ext_domain`, an `ext_domain_aliases`, or the host of
  one of its URIs). A local member on an unserved domain is still refused.
- **Presence is read, not copied**: the proxy's `Link` probes the AOR
  (OPTIONS, `probe_remote_aors`) and reports open/closed on the queue's
  domain, under the source `:"sip_servers:<slug>"`; one `watch-remote-aor.exs`
  instance per (proxy, AOR, package) SUBSCRIBEs `presence` and `dialog`
  through the proxy and reports the NOTIFYs — the dialog one translated into
  the RPID activity `on-the-phone`, which the queue reads as `:on_call`. For
  an external member the probed open/closed *is* its login.
- **Calls go through the proxy**: the INVITE's Request-URI stays the agent's
  AOR, the destination is stamped on the proxy's first reachable URI, with
  `ext_proxy2` as the fallback and no `aor:` on the leg (the occupancy comes
  from the proxy's dialog report, not from a local leg).
- **The `invalid` state**: computed at each sync and each sip_servers change,
  never persisted. A member whose declared proxies do not cover its AOR's
  domain is `invalid` — visible in `show` and in the pushed rows, not offered
  calls, never removed automatically; a proxy created afterwards makes it
  valid by itself, and deleting a proxy only invalidates the members it was
  the last covering proxy of.
- **The AOR attachment is automatic**: the queue attaches the member's AOR to
  its proxies (`aor.add`, idempotent) so probing and watching start, and
  detaches it only when no member of any queue references the couple any more.
- **kelescope** edits `ext_proxy1`/`ext_proxy2` on `member add` and shows them
  on the queue's members, with the `invalid` state.

Limits of this version: no credentials towards the external proxy — a proxy
that challenges the OPTIONS or the SUBSCRIBE reads `closed`; and the presence
collection resolves the latest report per (resource, source), so each reporter
kind (probes, presence watcher, dialog watcher) reports under its own source.

## Security

**CVE-2026-139965** corrected on the PostgreSQL connector: `postgrex` is
updated from **0.22.4 to 0.23.1**, the first unaffected version (CPU exhaustion
through a large decimal exponent in the `numeric` encoding). The requirement is
raised from `~> 0.19` to `~> 0.23.1` so the lock cannot go back below the fix.
The same release also enforces required channel binding (**CVE-2026-151446**).
The driver is the one used by the `auth_db` module and ships in the `kelixip`
package — upgrading to kelixip 1.10.2 brings the fix, nothing else to declare.


## Upgrading

1. `dnf upgrade kelixip kelixip-mod-*` — upgrade the modules together, they
   come from the same build.
2. Nothing to declare for the SQL tracing; for external agents, declare the
   `sip-proxy` server and add the members with `ext_proxy1=` (the queue and
   sip_servers modules must both be loaded).
3. `systemctl restart kelixip`.
