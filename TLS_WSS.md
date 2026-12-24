# TLS and WSS Transport Configuration

This document covers certificate management, runtime configuration, and operational
guidance for the TLS (`SIP.Transport.TLS` / `SIP.Transport.TLSListener`) and WSS
(`SIP.Transport.WSS`) transports.

For the TLS listener internal design, see [docs/design/DESIGN-SIPSTACK.md#34-listeners](docs/design/DESIGN-SIPSTACK.md#34-listeners).

---

## Certificate Requirements

Both TLS and WSS use X.509 certificates for authentication and encryption.
Two files are required:

| File | Purpose |
|---|---|
| Certificate (PEM) | Server identity sent to the peer during the TLS handshake |
| Private key (PEM) | Proves ownership of the certificate — keep this secret |

### Generating a self-signed certificate (development / testing)

```bash
# Generate a 2048-bit RSA key and a self-signed certificate valid for 365 days.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/private_key.pem \
  -out    certs/certificate.pem \
  -days   365 \
  -subj   "/C=FR/ST=Isere/L=Grenoble/O=Elixip/CN=localhost"
```

> Self-signed certificates are **not trusted by default** by remote peers. For a
> local test, each client must explicitly trust that certificate as its CA or set
> the documented `:tls_verify = false` exception in its own scenario/application
> env. Production peers must use a CA-signed certificate and keep verification on.

### Obtaining a CA-signed certificate (production)

Options, from simplest to most complex:

1. **Let's Encrypt / ACME** — free, auto-renewed, trusted everywhere.
   Use [certbot](https://certbot.eff.org/) or an ACME client library.
   Certificate lives in `/etc/letsencrypt/live/<domain>/`.

2. **Internal CA** — for closed-network deployments; sign with your organisation's CA.

3. **Commercial CA** — Digicert, Sectigo, etc.

After obtaining the certificate, place both files somewhere accessible to the Elixir
process (absolute paths are safest in production).

---

## Runtime Configuration

### Application environment (`config/config.exs` or `config/runtime.exs`)

```elixir
config :elixip2,
  # Path to the PEM certificate used by TLS and WSS server sockets.
  tls_certfile: "/etc/elixip/certs/certificate.pem",

  # Path to the unencrypted PEM private key.
  tls_keyfile: "/etc/elixip/certs/private_key.pem",

  # Outbound TLS/WSS chain + reference-identity verification (secure default).
  # Only literal false opts out; any other non-boolean value fails closed.
  tls_verify: true,

  # Optional private CA for outbound peers. It REPLACES the Certifi public
  # bundle; never combine it with that bundle. Must be a readable PEM file.
  # tls_cacertfile: "/etc/elixip/certs/interconnect-ca.pem",

  # Maximum simultaneous inbound TLS connections (default: 100).
  tls_max_connections: 200,

  # Allowed TLS versions. Restrict to :"tlsv1.3" only for highest security.
  # Default: [:"tlsv1.2", :"tlsv1.3"]
  tls_versions: [:"tlsv1.2", :"tlsv1.3"],

  # Cipher suite override (list of charlists, Mozilla "Intermediate" profile by default).
  # tls_ciphers: [~c"ECDHE-ECDSA-AES256-GCM-SHA384", ...]
```

> The `tls_certfile` and `tls_keyfile` keys are used both by the **TLS listener**
> (`TLSListener.init/1`) and by the **outbound TLS client** (`ImplHelpers.connect/2`).

### Outbound verification and flow identity

Outbound TLS and WSS verify the certificate chain **and the reference identity** by
default. Without `tls_cacertfile`, socket2 uses its Certifi public bundle. A
readable `tls_cacertfile` trusts that private CA **only**; the public bundle is not
silently unioned with it. Only `tls_verify: false` disables verification, and it is
an explicit insecure exception, not a compatibility default.

The identity is typed as `{:dns, name}` or `{:ip, address}`. It belongs to the
outbound proxy when one is configured, otherwise to the original SIP domain (also
when SRV located the address). DNS remains DNS after resolution and is sent as SNI.
An IP literal sends no SNI and must match an `iPAddress` SAN.

`SIP.Uri.tls_identity_source` records the provenance (`:direct`, `:proxy`, or
`{:srv, service_domain}`). The selector stamps this metadata on selected URIs and
rechecks it when a cached flow is reused; B2BUA and in-dialog request copies keep
it with the destination. Thus an SRV target cannot replace the service identity,
and changing the configured global proxy invalidates the old flow. `SIP.Transac`
revalidates every cached reliable flow before each new transaction; TLS/WSS also
recheck identity, provenance and trust policy. Only listener-accepted,
unregistered inbound flows are exempt.

The flow-reuse key contains the destination, typed identity, provenance
(`:direct`, `:proxy` (global), `:peer_proxy` (per-peer B2BUA), or `{:srv, service_domain}`), and verification policy,
including a fingerprint of the CA contents (not just its path). A provenance
change therefore cannot share a PID with an earlier direct/SRV/proxy flow, and
rotating a private CA at the same path cannot reuse a handshake opened under the
old trust store. When a transaction revalidates a cached reliable flow,
`reselect_transport/1` refuses the request if the original PID has died; this
path never launches a replacement connection. For WSS, a DNS identity requires
a DNS destination: an IP tuple plus DNS SNI is refused because socket2 derives
the HTTP `Host` header from the dial address. WSS resolution therefore retains
the hostname instead of replacing it with an A/AAAA tuple.

A standalone `elixipp` escript does not evaluate `config/runtime.exs`. A test
scenario that needs a private CA or the insecure exception sets it explicitly
before dialling:

```elixir
# Private interconnect CA (preferred):
Application.put_env(:elixip2, :tls_cacertfile, "/etc/elixip/certs/interconnect-ca.pem")

# OR, only for a self-signed local test, the explicit insecure exception:
Application.put_env(:elixip2, :tls_verify, false)
```

### Per-listener override (tests and programmatic use)

When starting a listener directly, pass overrides in the opts keyword list:

```elixir
GenServer.start(SIP.Transport.TLSListener,
  {:all, 5061, [
    certfile: "/path/to/cert.pem",
    keyfile:  "/path/to/key.pem",
    max_connections: 50
  ]})
```

---

## Starting a TLS Listener via `elixipp`

```bash
elixipp --listen tls:5061 --tls-cert certs/certificate.pem --tls-key certs/private_key.pem \
        apps/elixip2/scenarios/uas_register.exs
```

The `--listen tls:PORT` option is parsed by `ElixippCLI`. The listener reads
`tls_certfile` / `tls_keyfile` from the application environment, so set them in
`config/runtime.exs` or via environment variables before startup.

---

## WSS (WebSocket over TLS)

WSS uses the same certificates as TLS. The `SIP.Transport.WSS` outbound client
reads `tls_certfile` and `tls_keyfile` through `ImplHelpers.connect/2` (`:wss` branch).

A WSS **listener** (`SIP.Transport.WSSListener`) is not yet implemented. When added,
it will follow the same pattern as `SIP.Transport.TLSListener` but wrap the accepted
TLS socket in a WebSocket upgrade handshake before spawning a `SIP.Transport.WSS`
inbound instance.

---

## Security Recommendations

| Topic | Recommendation |
|---|---|
| Key protection | Set permissions `chmod 600 private_key.pem`; never commit to git |
| TLS versions | Disable TLS 1.0 and 1.1 (already excluded by default) |
| Certificate expiry | Automate renewal (Let's Encrypt with 90-day certs) |
| Client auth (mTLS) | Add `{:verify, :verify_peer}` and `{:cacertfile, "..."}` for mutual TLS |
| SNI | For multi-domain servers, add `{:sni_hosts, [{hostname, ssl_opts}]}` |

### Enabling mutual TLS (mTLS)

To require the client to present a certificate, add to the listener opts:

```elixir
{:verify, :verify_peer},
{:cacertfile, to_charlist("/path/to/ca-bundle.pem")},
{:fail_if_no_peer_cert, true}
```

---

## Troubleshooting

### `{:error, :enoent}` on startup

The certfile or keyfile path does not exist or is not readable by the OS user running
Elixir. Verify the paths and file permissions.

### Handshake timeout / `tls_alert`

- Self-signed cert rejected by client: configure its CA explicitly with
  `tls_cacertfile`, or set `tls_verify: false` only for the documented local-test
  exception. Check the DNS SAN (or `iPAddress` SAN for an IP literal); a trusted
  chain with the wrong name is still rejected and must not trigger a downgrade.
- Version mismatch: ensure both sides support a common TLS version
  (e.g. both allow `:"tlsv1.2"`).
- Cipher mismatch: check `tls_ciphers` on both ends.

### `{:error, :closed}` immediately after connect

Connection limit reached (`tls_max_connections`). Raise the limit or investigate why
connections are not being released.
