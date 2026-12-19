#!/usr/bin/env bash
# Build the kelixip .deb packages (core + one per module) on this host.
#
#   packaging/build-deb.sh   ->  packaging/dist/*.deb
#
# Must run on the Debian/Ubuntu release you are targeting: the release embeds an
# ERTS linked against the build host's glibc/OpenSSL, and the Depends are computed
# from that host's library packages (libssl3 on Ubuntu 22.04, libssl3t64 on 24.04+).
# One .deb per target release, therefore — same rule as one RPM per EL major. On any
# other distribution use build-in-container.sh. See packaging/README.md.
#
# No debhelper, no dpkg-buildpackage: the payload is a pre-assembled `mix release`
# tree, so there is nothing to compile at package time and `dpkg-deb --build` over
# an explicit tree is the honest shape — the same one the .spec's %install has.
set -euo pipefail

# Every directory this script creates implicitly (install -d only chmods the last
# component) must be 0755 root:root, not the developer's group-writable 0775.
umask 022

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$REPO/packaging/build"
DEBDIR="$REPO/packaging/deb"
DIST="$REPO/packaging/dist"
WORK="$BUILD/deb"

die() { echo "build-deb.sh: $*" >&2; exit 1; }

command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb not found — this needs a Debian/Ubuntu host (apt install dpkg-dev)"

# --- version ----------------------------------------------------------------
# The deb version (upstream + revision) comes from debian/changelog, as it must;
# the upstream part has to agree with apps/kelixip/mix.exs, and a silent
# disagreement would ship a mislabelled package. Bump both together.
deb_version=$(sed -n '1s/^kelixip (\([^)]*\)).*/\1/p' "$DEBDIR/changelog")
[ -n "$deb_version" ] || die "cannot read the version from packaging/deb/changelog"
upstream_version="${deb_version%%-*}"
mix_version=$(sed -n 's/^ *version: "\([0-9][^"]*\)".*/\1/p' "$REPO/apps/kelixip/mix.exs" | head -1)
[ -n "$mix_version" ] || die "cannot read the version from apps/kelixip/mix.exs"
[ "$upstream_version" = "$mix_version" ] || \
  die "version mismatch — mix.exs says $mix_version, deb/changelog says $upstream_version"

arch=$(dpkg --print-architecture)

# --- the payload ------------------------------------------------------------
# Same staging step as the RPM: one release, one set of modules, two packages.
KELIXIP_TARGET=deb "$REPO/packaging/stage.sh"
stage="$BUILD/kelixip-$mix_version"
[ -d "$stage" ] || die "$stage is missing — stage.sh did not leave its tree"

rm -rf "$WORK"
mkdir -p "$WORK" "$DIST"

# --- helpers ----------------------------------------------------------------

# render <template> <output> KEY=VALUE...   — substitute @KEY@, in bash so that
# nothing in the values (parentheses, commas, >=) needs sed escaping.
render() {
  local tpl="$1" out="$2"; shift 2
  local content kv
  content=$(cat "$tpl")
  for kv in "$@"; do
    content=${content//"@${kv%%=*}@"/"${kv#*=}"}
  done
  printf '%s\n' "$content" > "$out"
}

is_elf() {
  [ "$(dd if="$1" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c46" ]
}

# The core's Depends are computed, never hand-written. The payload's ERTS is native
# code — beam.smp, erl_child_setup, inet_gethost, the crypto NIF linked to OpenSSL —
# and dpkg-shlibdeps is the only thing that knows which package on THIS release
# provides each soname. That is also what pins the package to the release it was
# built on, which is exactly what we want given the embedded ERTS.
compute_depends() {
  local root="$1" sd="$WORK/.shlibdeps" f out
  local -a elfs=()
  while IFS= read -r f; do
    is_elf "$f" && elfs+=("$f")
  done < <(find "$root/usr/lib/kelixip" -type f \( -name '*.so' -o -perm -u+x \) | sort)

  if [ "${#elfs[@]}" -eq 0 ]; then
    die "found no ELF binary under the staged release — is include_erts still on?"
  fi

  if command -v dpkg-shlibdeps >/dev/null 2>&1; then
    # dpkg-shlibdeps insists on being run from a source tree with debian/control;
    # a two-stanza stub is all it reads. -O prints to stdout instead of substvars.
    mkdir -p "$sd/debian"
    printf 'Source: kelixip\n\nPackage: kelixip\nArchitecture: any\n' > "$sd/debian/control"
    if out=$( cd "$sd" && dpkg-shlibdeps -O --ignore-missing-info "${elfs[@]}" 2>"$sd/warnings" ); then
      echo "${out#shlibs:Depends=}"
      return 0
    fi
    echo "WARNING: dpkg-shlibdeps failed, falling back to a hand-written Depends." >&2
    sed 's/^/         /' "$sd/warnings" >&2 || true
  else
    echo "WARNING: dpkg-shlibdeps not found (apt install dpkg-dev); using a hand-written Depends." >&2
  fi
  # Fallback: the libraries the ERTS actually links, with the alternatives that
  # cover the releases whose soname packages differ.
  echo 'libc6, libssl3 | libssl3t64, libncursesw6 | libncurses6, libtinfo6, zlib1g'
}

# finish_package <root> <control template> <package name> [KEY=VALUE...]
# Installed-Size and md5sums have to be computed on the finished tree, so the
# control file is rendered last.
finish_package() {
  local root="$1" tpl="$2" name="$3"; shift 3
  local size deb
  size=$(du -ks --exclude=DEBIAN "$root" | cut -f1)
  install -d -m 0755 "$root/DEBIAN"
  render "$tpl" "$root/DEBIAN/control" \
      VERSION="$deb_version" ARCH="$arch" INSTALLED_SIZE="$size" "$@"
  ( cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' \
      | xargs -0 -r md5sum > DEBIAN/md5sums )
  chmod 0644 "$root/DEBIAN/control" "$root/DEBIAN/md5sums"
  deb="$DIST/${name}_${deb_version}_${arch}.deb"
  dpkg-deb --build --root-owner-group "$root" "$deb" >/dev/null
  echo "==> $deb ($(du -h "$deb" | cut -f1))"
}

# install_doc <root> <package name> — /usr/share/doc/<pkg>: copyright and the
# changelog are what dpkg-land expects of every package.
install_doc() {
  local root="$1" name="$2" docdir="$1/usr/share/doc/$2"
  install -d -m 0755 "$docdir"
  install -m 0644 "$DEBDIR/copyright" "$docdir/copyright"
  gzip -9nc "$DEBDIR/changelog" > "$docdir/changelog.Debian.gz"
  chmod 0644 "$docdir/changelog.Debian.gz"
}

# --- the core package -------------------------------------------------------
# This mirrors the .spec's %install section, path for path.
echo "==> assembling kelixip"
root="$WORK/kelixip"

# The release itself, plus the root-owned directory modules are loaded from.
install -d -m 0755 "$root/usr/lib/kelixip"
cp -a "$stage/rel/." "$root/usr/lib/kelixip/"
install -d -m 0755 "$root/usr/lib/kelixip/modules"

# kelictl is a command inside the release; kelixip is the release's own control
# script. Both resolve their own symlink, so /usr/sbin entries are enough.
install -d -m 0755 "$root/usr/sbin"
ln -s ../lib/kelixip/bin/kelictl "$root/usr/sbin/kelictl"
ln -s ../lib/kelixip/bin/kelixip "$root/usr/sbin/kelixip"

# script_dir — the reference scenario scripts. The ones that drive a module-less
# core stay here; the mcu and presence scripts are unusable without their module
# (every verb they call is its own), so build_module ships them instead.
install -d -m 0755 "$root/usr/share/kelixip"
for exs in "$stage"/scripts/*.exs; do
  case ${exs##*/} in mcu*.exs | presence-*.exs | registrar-presence.exs | *-chat.exs | acd*.exs | *-agent.exs | queue*.exs) continue ;; esac
  install -m 0644 "$exs" "$root/usr/share/kelixip/"
done

# Configuration. Unpacked 0640 root:root; postinst moves the group to kelixip,
# which is the one thing dpkg cannot express (the user does not exist at unpack).
# The staged copies name the RPM's /etc/sysconfig path, so rewrite the references
# instead of keeping a second, drifting copy of each file.
# Their comments also name the EL package manager and the RPM's module package
# name; an admin reading the file must find a command that works on this host.
install -d -m 0750 "$root/etc/kelixip" "$root/etc/kelixip/tls"
for toml in config.toml domains.toml.example; do
  sed -e 's,/etc/sysconfig/kelixip,/etc/default/kelixip,g' \
      -e 's,dnf install,apt install,g' \
      -e 's,kelixip-mod-auth_db,kelixip-mod-auth-db,g' \
      -e 's,kelixip-mod-mcu_presence,kelixip-mod-mcu-presence,g' \
      -e 's,kelixip-mod-dialog_state,kelixip-mod-dialog-state,g' \
      -e 's,kelixip-mod-sip_servers,kelixip-mod-sip-servers,g' \
      "$stage/config/$toml" > "$WORK/$toml"
done
install -m 0640 "$WORK/config.toml" "$root/etc/kelixip/config.toml"

install -d -m 0755 "$root/etc/default"
sed -e 's,/etc/sysconfig/kelixip,/etc/default/kelixip,g' \
    -e 's,%post generated,the postinst generated,' \
    "$stage/sysconfig/kelixip" > "$root/etc/default/kelixip"
chmod 0644 "$root/etc/default/kelixip"

# /lib/systemd/system, not /usr/lib: identical under merged-/usr and still right on
# a host without it.
install -D -m 0644 "$stage/systemd/kelixip.service" "$root/lib/systemd/system/kelixip.service"

# Shell completion for kelictl. Inert without the bash-completion package, hence a
# weak dependency only: the file is data, loaded by basename when the operator types.
install -D -m 0644 "$stage/completion/kelictl" \
  "$root/usr/share/bash-completion/completions/kelictl"

# The fail2ban filters and the jail example, as data the operator links into
# /etc/fail2ban (doc/running.md, "fail2ban"); and the rotation of the security log,
# a conffile like the rest of /etc.
install -d -m 0755 "$root/usr/share/kelixip/fail2ban/filter.d" \
  "$root/usr/share/kelixip/fail2ban/jail.d"
install -m 0644 "$stage"/fail2ban/filter.d/*.conf "$root/usr/share/kelixip/fail2ban/filter.d/"
install -m 0644 "$stage"/fail2ban/jail.d/*.conf "$root/usr/share/kelixip/fail2ban/jail.d/"
install -D -m 0644 "$stage/logrotate/kelixip" "$root/etc/logrotate.d/kelixip"

# Mutable state (future usrloc persistence, operator-installed scripts) and the log
# directory used when stdout is redirected; postinst chowns both to the service.
install -d -m 0750 "$root/var/lib/kelixip" "$root/var/log/kelixip"

install_doc "$root" kelixip
install -m 0644 "$stage"/doc/*.md "$WORK/domains.toml.example" "$root/usr/share/doc/kelixip/"

# Without debhelper nothing marks a file under /etc as a conffile — DEBIAN/conffiles
# is what makes dpkg keep the admin's config.toml on upgrade (the .spec's
# %config(noreplace)).
install -d -m 0755 "$root/DEBIAN"
install -m 0644 "$DEBDIR/conffiles" "$root/DEBIAN/conffiles"
for script in preinst postinst prerm postrm; do
  install -m 0755 "$DEBDIR/$script" "$root/DEBIAN/$script"
done

# The distribution cookie is NOT shipped: one cookie baked into the package would
# be the same secret on every installation (stage.sh already dropped it; belt and
# braces, because shipping it would be a silent security regression).
rm -f "$root/usr/lib/kelixip/releases/COOKIE"

depends=$(compute_depends "$root")
echo "==> Depends: $depends"
finish_package "$root" "$DEBDIR/control.in" kelixip DEPENDS="$depends, adduser, systemd"

# --- one package per loadable module ----------------------------------------
# The core implements no SIP function: a deployment installs only the modules it
# uses (a conferencing-only product installs kelixip-mod-mcu and nothing else).
# The beam and doc arguments are space-separated lists of globs, each expanded
# under its own staging directory.
build_module() {
  local name="$1" tpl="$3" script_glob="${5:-}" sql="${6:-}"
  local mroot="$WORK/$name" g beam_globs doc_globs
  read -r -a beam_globs <<< "$2"
  read -r -a doc_globs <<< "$4"
  echo "==> assembling $name"
  install -d -m 0755 "$mroot/usr/lib/kelixip/modules"
  for g in "${beam_globs[@]}"; do
    install -m 0644 "$stage"/modules/$g "$mroot/usr/lib/kelixip/modules/"
  done
  install_doc "$mroot" "$name"
  # Its own document, alongside the copyright: what the docs on a host describe is
  # then what that host can actually do (the .spec's %doc for the same subpackage).
  for g in "${doc_globs[@]}"; do
    install -m 0644 "$stage"/doc/modules/$g "$mroot/usr/share/doc/$name/"
  done
  # Reference scripts that only this module can run. script_dir itself belongs to
  # the core, which the module depends on at the same version, so dropping files
  # into it needs no directory of our own (the .spec's %files mod-mcu).
  if [ -n "$script_glob" ]; then
    install -d -m 0755 "$mroot/usr/share/kelixip"
    # one glob per word: "$stage"/scripts/$script_glob would prefix only the
    # first word of a multi-glob list
    for g in $script_glob; do
      install -m 0644 "$stage"/scripts/$g "$mroot/usr/share/kelixip/"
    done
    # dpkg keeps conffiles on upgrade, the way the .spec's %config(noreplace)
    # does for the RPM: an edited reference script survives, the packaged one
    # lands next to it as .dpkg-dist.
    install -d -m 0755 "$mroot/DEBIAN"
    for g in $script_glob; do
      for f in "$stage"/scripts/$g; do
        echo "/usr/share/kelixip/${f##*/}"
      done
    done > "$mroot/DEBIAN/conffiles"
  fi
  # The DDL of a module that owns a schema, for the operator to run (the .spec's
  # %files mod-silo): the module checks the schema, it never creates it.
  if [ -n "$sql" ]; then
    install -d -m 0755 "$mroot/usr/share/kelixip/sql/$sql"
    install -m 0644 "$stage"/sql/"$sql"/*.sql "$mroot/usr/share/kelixip/sql/$sql/"
  fi
  finish_package "$mroot" "$tpl" "$name"
}

# The .beam globs keep their trailing wildcard on purpose: a module is one named
# module plus its implementation (Mcu.Client, Mcu.Adapter.Conn, Registrar.Contact,
# …), and shipping only the named one installs a module whose every call fails.
# mcu is the exception that proves it: `Mcu*` would also take McuPresence, so it
# names `Mcu` and `Mcu.*`.
build_module kelixip-mod-registrar 'Elixir.Kelix.Mod.Registrar*.beam' "$DEBDIR/control-mod-registrar.in" 'registrar.md'
build_module kelixip-mod-auth-db   'Elixir.Kelix.Mod.AuthDb*.beam'    "$DEBDIR/control-mod-auth-db.in"   'auth_db.md'
build_module kelixip-mod-mcu       'Elixir.Kelix.Mod.Mcu.beam Elixir.Kelix.Mod.Mcu.*.beam' \
  "$DEBDIR/control-mod-mcu.in" 'mcu.md mcu-api.md mcu_module_guide.md' 'mcu*.exs'
build_module kelixip-mod-presence  'Elixir.Kelix.Mod.Presence*.beam'  "$DEBDIR/control-mod-presence.in"  'presence.md' '*presence*.exs'
build_module kelixip-mod-mcu-presence 'Elixir.Kelix.Mod.McuPresence*.beam' \
  "$DEBDIR/control-mod-mcu-presence.in" 'mcu_presence.md'
build_module kelixip-mod-dialog-state 'Elixir.Kelix.Mod.DialogState*.beam' \
  "$DEBDIR/control-mod-dialog-state.in" 'dialog_state.md'
build_module kelixip-mod-silo 'Elixir.Kelix.Mod.Silo*.beam' \
  "$DEBDIR/control-mod-silo.in" 'silo.md' '*-chat.exs' silo
build_module kelixip-mod-conversation 'Elixir.Kelix.Mod.Conversation*.beam' \
  "$DEBDIR/control-mod-conversation.in" 'conversation.md' '' conversation
build_module kelixip-mod-sip-servers 'Elixir.Kelix.Mod.SipServers*.beam' \
  "$DEBDIR/control-mod-sip-servers.in" 'sip_servers.md'
build_module kelixip-mod-captioning 'Elixir.Kelix.Mod.Captioning*.beam' \
  "$DEBDIR/control-mod-captioning.in" 'captioning.md'
# Queue.beam + Queue.*.beam, NOT Queue*: since queuemetrics another module
# name starts with Queue, and a Queue* glob would ship its beams here too.
build_module kelixip-mod-queue 'Elixir.Kelix.Mod.Queue.beam Elixir.Kelix.Mod.Queue.*.beam' \
  "$DEBDIR/control-mod-queue.in" 'queue.md' 'acd*.exs *-agent.exs queue*.exs'
build_module kelixip-mod-queuemetrics 'Elixir.Kelix.Mod.Queuemetrics.beam Elixir.Kelix.Mod.Queuemetrics.*.beam' \
  "$DEBDIR/control-mod-queuemetrics.in" 'queuemetrics.md'

echo "==> packages in packaging/dist:"
ls -1 "$DIST"/*.deb
