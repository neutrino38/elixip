# Packaging kelixip / elixipp (design §12.1, §15 P10)

Produces the packages below — RPM for Alma Linux 9, deb for Ubuntu/Debian (elixipp:
RPM only so far) — from one `mix release` plus one `mix escript.build`:

| Package (RPM / deb) | Contents |
|---|---|
| `kelixip` | the release (embedded ERTS) + `kelictl` + systemd unit + `/etc/kelixip` |
| `kelixip-mod-registrar` | `Kelix.Mod.Registrar` bytecode, dropped into `module_dir` |
| `kelixip-mod-auth_db` / `kelixip-mod-auth-db` | `Kelix.Mod.AuthDb` bytecode, dropped into `module_dir` |
| `kelixip-mod-mcu` | `Kelix.Mod.Mcu` bytecode — the conference mixer, which also needs a reachable media server |
| `kelixip-mod-presence` | `Kelix.Mod.Presence` bytecode — the presence collection, with its reference scripts |
| `kelixip-mod-mcu_presence` / `kelixip-mod-mcu-presence` | `Kelix.Mod.McuPresence` bytecode — conference rooms as presentities; requires the two above |
| `kelixip-mod-dialog_state` / `kelixip-mod-dialog-state` | `Kelix.Mod.DialogState` bytecode — the call occupancy of the served users (BLF, on-the-phone); requires `kelixip-mod-presence` |
| `kelixip-mod-silo` | `Kelix.Mod.Silo` bytecode — store-and-forward of instant messages, with its DDL (`/usr/share/kelixip/sql/silo/`) and the reference chat scripts |
| `kelixip-mod-conversation` | `Kelix.Mod.Conversation` bytecode — hibernated chat conversations, with its DDL (`/usr/share/kelixip/sql/conversation/`) |
| `kelixip-mod-sip_servers` / `kelixip-mod-sip-servers` | `Kelix.Mod.SipServers` bytecode — the remote SIP servers of a domain: application servers, proxies, trunks |
| `kelixip-mod-captioning` | `Kelix.Mod.Captioning` bytecode — the correction service of a captioned call: answers the client's captioning INFO with a speech-server token |
| `kelixip-mod-queue` | `Kelix.Mod.Queue` bytecode — call queues (ACD): distribution of an incoming call to the logged-in agents of its queue, agent login, the live `{:kelix_queues, ...}` view, with the reference scripts `acd.exs`, `subscribe-agent.exs`, `register-agent.exs`; requires the registrar, presence and dialog_state packages |
| `elixipp` | the test-tool escript (`/usr/bin/elixipp`) + `ELIXIPP.md`/`FSL.md` |

Each module package carries **its own document** under `/usr/share/doc/<package>/`,
so what the docs on a host describe is what that host can actually do.

The core ships **no SIP function**: a deployment installs only the modules it uses
(a conferencing-only product installs `kelixip-mod-mcu` and nothing else). See
[../docs/kelixip/installation.md](../docs/kelixip/installation.md) for the admin
side — this file is about producing the artifacts.

`elixipp` is unrelated to that split: it is the standalone test tool, one escript,
installed on whatever host runs test scenarios — never on a kelixip node.

## Build

```bash
# kelixip RPM, on an Alma Linux 9 host:
packaging/build-rpm.sh                              # -> packaging/dist/kelixip*.rpm

# kelixip deb, on the Ubuntu/Debian release you are targeting:
packaging/build-deb.sh                              # -> packaging/dist/*.deb

# kelixip, anywhere else (needs podman or docker):
packaging/build-in-container.sh                     # RPM, almalinux:9
packaging/build-in-container.sh --target ubuntu     # deb, ubuntu:24.04
packaging/build-in-container.sh --target ubuntu --os-version 22.04

# elixipp RPM — pure BEAM bytecode, no target-OS requirement:
packaging/build-rpm-elixipp.sh                      # -> packaging/dist/elixipp*.rpm
```

➡️ **[../BUILD.md § Building the RPM packages](../BUILD.md#building-the-rpm-packages-alma-linux-9)**
and **[§ Building the deb packages](../BUILD.md#building-the-deb-packages-ubuntu--debian)**
are the full guides: how to set up each build host (Erlang, Elixir, `rpmbuild` /
`dpkg-dev`), what comes out, and how to install and verify it.

Both kelixip paths run `packaging/stage.sh` first, which assembles the release + the
module `.beam` into `packaging/build/kelixip-<version>/` **and** the tarball
`packaging/build/SOURCES/kelixip-<version>.tar.gz` — `rpmbuild` consumes the tarball
(its `Source0`), `build-deb.sh` the tree. One staging step, one payload, two package
formats. The version comes from `apps/kelixip/mix.exs` and each build **fails loudly**
if its own metadata disagrees with it — `rpm/kelixip.spec`'s `Version:` for the RPM,
the first line of `deb/changelog` for the deb. Bump all three.

The **Release** is a separate question, and nothing computes it: `rpm/kelixip.spec`'s
`Release:` and the revision in `deb/changelog` are bumped by hand, for every build that
leaves the machine. Two payloads must never share one NEVRA — rpm identifies a package
by it, so `dnf install` over an already-installed NEVRA reports "already installed" and
the host quietly keeps the older payload. The version-change procedure is in the root
`CLAUDE.md`.

> **Build on the target OS.** The release embeds ERTS, which is **native code**
> dynamically linked to the build host's glibc/OpenSSL/ncurses — assemble it on
> Debian and it fails to load on AL9, and vice-versa. The `.spec`, the deb control
> files and the scriptlets are portable; the payload is not. For the deb there is a
> second reason: `dpkg-shlibdeps` computes the `Depends` from the build host, so they
> name that release's library packages (`libssl3` on Ubuntu 22.04, `libssl3t64` on
> 24.04+). One package per target release. Why, and the Erlang/Elixir source options,
> in [../docs/design/DESIGN-KELIXIP.md#12-packaging](../docs/design/DESIGN-KELIXIP.md#12-packaging).

`elixipp` has its own `packaging/stage-elixipp.sh`, independent of the kelixip
staging above: it runs `mix escript.build` and stages the resulting escript (pure
BEAM bytecode, no embedded ERTS) into `packaging/build/elixipp-<version>/` and
`packaging/build/SOURCES/elixipp-<version>.tar.gz`. No target-OS constraint applies
— the version still comes from `apps/elixipp/mix.exs` and must match
`rpm/elixipp.spec`'s `Version:`, checked the same way.

## Files here

| Path | Role |
|---|---|
| `rpm/kelixip.spec` | the spec: `%files` on the FHS layout, `%pre` user creation, `%post` cookie, subpackages |
| `deb/control*.in` | one control template per package (`@VERSION@`, `@ARCH@`, `@DEPENDS@`, `@INSTALLED_SIZE@`) |
| `deb/preinst`, `deb/postinst`, `deb/prerm`, `deb/postrm` | the maintainer scripts: user creation, ownership, cookie, `domains.toml`, systemd |
| `deb/conffiles` | what dpkg must keep on upgrade — the deb's `%config(noreplace)` |
| `deb/changelog`, `deb/copyright` | the deb version (single source for its revision) and the licence |
| `systemd/kelixip.service` | the unit — unprivileged, `ExecStop` drains, hardened |
| `sysconfig/kelixip` | the environment file: node name, cookie, TOML paths |
| `config/config.toml` | the shipped default, kept on upgrade |
| `config/domains.toml.example` | the commented example, installed as `/usr/share/doc/kelixip/domains.toml.example`. The node reads `/var/lib/kelixip/domains.toml`, which the package creates and never overwrites |
| `completion/kelictl` | the CLI's bash completion, installed under `/usr/share/bash-completion/completions/` by both packages |
| `fail2ban/filter.d/*.conf`, `fail2ban/jail.d/kelixip.conf` | the fail2ban filters and the jail example, installed under `/usr/share/kelixip/fail2ban/` by both packages; `apps/kelixip/test/fail2ban_filter_test.exs` holds them to the lines the node writes |
| `logrotate/kelixip` | the rotation of `[security] log_file`, installed as `/etc/logrotate.d/kelixip` and kept on upgrade |
| `stage.sh`, `build-rpm.sh`, `build-deb.sh` | the kelixip builds |
| `build-in-container.sh`, `Containerfile.al9`, `Containerfile.ubuntu` | the containerised kelixip builds |
| `rpm/elixipp.spec` | the elixipp spec: one file, one package, no subpackages |
| `stage-elixipp.sh`, `build-rpm-elixipp.sh` | the elixipp build |
| `build/`, `dist/` | outputs, git-ignored |

`sysconfig/kelixip` is the single source for the environment file: the RPM installs
it as `/etc/sysconfig/kelixip`, and `build-deb.sh` installs it as
`/etc/default/kelixip` after rewriting the path it names in its own comments — the
alternative being a second copy of the same file, drifting.

## Three things the packages do deliberately

**The cookie is generated per host.** The Erlang distribution cookie is the
credential `kelictl` authenticates with, so shipping one inside the package would
make it the same secret on every installation. `releases/COOKIE` is therefore
excluded from the payload, generated from `/dev/urandom` at install time (0640
root:kelixip), kept across upgrades and removed on erase. On the RPM it is `%ghost` +
`%post`; on the deb, `postinst` + `postrm`.

**`module_dir` is root-owned and not writable by the service.** Loading a `.beam`
is executing code: the service must not be able to plant one. `stage.sh` also
normalises the release tree to 0755/0644 root-owned, because `mix release` inherits
the developer's umask and can hand over a group-writable tree.

**The unit is enabled but not started by the install.** The shipped `config.toml` is
a template: it binds 5060 and serves no domain. Starting it before an admin has read
it would grab the port and answer 404, which is worse than nothing happening. The
RPM's `%systemd_post` and the deb's `postinst` both stop at enabling.

## Not done yet

- **`RELEASE_NODE` ↔ `server.node_name` auto-sync.** Both are set in the environment
  file, which the unit *and* `rel/env.sh` read, so there is now one place to edit
  instead of two — but nothing yet *derives* the VM node name from the TOML at boot,
  so a mismatch is still possible.
- No `%check` / no test at package time: the suite runs from the repo
  (`mix test --exclude live`), not from the staged payload.
- No repository metadata (`createrepo` / `reprepro`) and no signing: the artifacts are
  loose files today.
- **No elixipp deb, no container build.** Only `build-rpm-elixipp.sh` exists; nothing
  under `build-in-container.sh` builds it yet.
