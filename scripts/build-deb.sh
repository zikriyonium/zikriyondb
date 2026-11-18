#!/usr/bin/env bash
# Build the .deb packages: scripts/build-deb.sh VERSION ARCH BIN_DIR OUT_DIR
#   ARCH: amd64 | arm64.  BIN_DIR holds the static binaries zikriyon and zikriyon-relay.
set -euo pipefail
VERSION="$1"; ARCH="$2"; BIN="$3"; OUT="$4"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MAINT="ZEAIPC <founder@zeaipc.info>"
DATE="$(date -R)"
mkdir -p "$OUT"; TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

docs() { # stage, package
  local d="$1/usr/share/doc/$2"; install -d "$d"
  install -m 0644 "$ROOT/LICENSE" "$ROOT/NOTICE" "$d/"
  cat > "$d/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ZikriyonDB
Upstream-Contact: $MAINT
Source: https://zikriyondb.zeaipc.in

Files: *
Copyright: 2026 ZEAIPC (Zikr-e-Ameen Innovations & Programming Corporation)
License: BUSL-1.1
 ZikriyonDB is source-available under the Business Source License 1.1 (see
 /usr/share/doc/$2/LICENSE). It is not an OSI open source licence. Each version
 becomes available under the Apache License, Version 2.0 four years after its
 first public release.
EOF
  printf '%s (%s) stable; urgency=medium\n\n  * Release %s.\n\n -- %s  %s\n' "$2" "$VERSION" "$VERSION" "$MAINT" "$DATE" | gzip -9n > "$d/changelog.gz"
}

build() { # stage, package
  chmod 0755 "$1/DEBIAN"/postinst "$1/DEBIAN"/prerm "$1/DEBIAN"/postrm
  dpkg-deb --root-owner-group --build "$1" "$OUT/${2}_${VERSION}_${ARCH}.deb" >/dev/null
  echo "built $OUT/${2}_${VERSION}_${ARCH}.deb"
}

# ---------------------------------------------------------------- zikriyondb
S="$TMP/zikriyondb"; install -d "$S/DEBIAN" "$S/usr/bin" "$S/lib/systemd/system" "$S/usr/share/man/man1"
install -m 0755 "$BIN/zikriyon" "$S/usr/bin/zikriyon"
cat > "$S/usr/bin/zikriyonctl" <<'EOF'
#!/bin/sh
# Runs the zikriyon command line as the database's service user, on the packaged database.
CFG=/var/lib/zikriyondb/zikriyon.json
case "${1:-help}" in help|--help|-h|version|--version) exec /usr/bin/zikriyon "$@" ;; esac
if [ "$(id -u)" -eq 0 ]; then exec runuser -u zikriyondb -- /usr/bin/zikriyon "$@" --config "$CFG"; fi
exec sudo -u zikriyondb /usr/bin/zikriyon "$@" --config "$CFG"
EOF
chmod 0755 "$S/usr/bin/zikriyonctl"
cat > "$S/lib/systemd/system/zikriyondb.service" <<'EOF'
[Unit]
Description=ZikriyonDB database server
Documentation=https://zikriyondb.zeaipc.in
After=network-online.target
Wants=network-online.target

[Service]
User=zikriyondb
Group=zikriyondb
WorkingDirectory=/var/lib/zikriyondb
ExecStart=/usr/bin/zikriyon serve --config /var/lib/zikriyondb/zikriyon.json
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadWritePaths=/var/lib/zikriyondb
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
cat > "$TMP/zikriyon.1" <<'EOF'
.TH ZIKRIYON 1 "" "ZikriyonDB" "User Commands"
.SH NAME
zikriyon \- ZikriyonDB command line
.SH SYNOPSIS
.B zikriyon
.I command
[options]
.br
.B zikriyonctl
.I command
[options]
.SH DESCRIPTION
ZikriyonDB is a small, crash-safe SQL database with a built-in HTTP/JSON API.
The package installs a service (\fBzikriyondb.service\fR) listening on 127.0.0.1:7860.
\fBzikriyonctl\fR runs \fBzikriyon\fR on that database as the service user.
.SH FILES
.TP
/var/lib/zikriyondb
database, configuration and backups
.TP
/etc/zikriyondb/admin.key
the administrator API key created at installation (readable by root only)
.SH EXAMPLES
.nf
sudo cat /etc/zikriyondb/admin.key
curl http://127.0.0.1:7860/v1/health
zikriyonctl add-key --name web --role app
zikriyonctl help
.fi
.SH LICENSE
Business Source License 1.1 (source-available). See /usr/share/doc/zikriyondb/LICENSE.
.SH SEE ALSO
https://zikriyondb.zeaipc.in
EOF
gzip -9n -c "$TMP/zikriyon.1" > "$S/usr/share/man/man1/zikriyon.1.gz"
docs "$S" zikriyondb
cat > "$S/DEBIAN/control" <<EOF
Package: zikriyondb
Version: $VERSION
Architecture: $ARCH
Maintainer: $MAINT
Section: database
Priority: optional
Recommends: sudo, curl
Homepage: https://zikriyondb.zeaipc.in
Description: small, crash-safe SQL database with an HTTP API
 ZikriyonDB stores data in a single file with a write-ahead log, speaks SQL
 (joins, indexes, transactions, row-level security) and serves a JSON HTTP API
 that web pages can call directly. It can publish itself on a public HTTPS
 address through an outbound tunnel, so it also runs on phones and small
 devices behind a router.
 .
 Source-available under the Business Source License 1.1.
EOF
cat > "$S/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group zikriyondb >/dev/null || groupadd --system zikriyondb
  id zikriyondb >/dev/null 2>&1 || useradd --system --gid zikriyondb \
      --home-dir /var/lib/zikriyondb --no-create-home --shell /usr/sbin/nologin zikriyondb
  install -d -o zikriyondb -g zikriyondb -m 0750 /var/lib/zikriyondb
  install -d -o root -g zikriyondb -m 0750 /etc/zikriyondb
  if [ ! -f /var/lib/zikriyondb/zikriyon.json ]; then
    out=$(runuser -u zikriyondb -- /usr/bin/zikriyon init --dir /var/lib/zikriyondb --listen 127.0.0.1:7860 2>&1) \
      || { echo "$out" >&2; exit 1; }
    key=$(printf '%s' "$out" | grep -o 'zk_sec_[0-9a-f]*' | head -n1)
    if [ -n "$key" ]; then
      (umask 077; printf '%s\n' "$key" > /etc/zikriyondb/admin.key)
      chown root:root /etc/zikriyondb/admin.key; chmod 600 /etc/zikriyondb/admin.key
      echo "ZikriyonDB: administrator key saved in /etc/zikriyondb/admin.key (sudo cat /etc/zikriyondb/admin.key)"
    fi
    ln -sf /var/lib/zikriyondb/zikriyon.json /etc/zikriyondb/zikriyon.json
  fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable zikriyondb.service >/dev/null 2>&1 || true
    systemctl restart zikriyondb.service || true
  fi
fi
exit 0
EOF
cat > "$S/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl stop zikriyondb.service >/dev/null 2>&1 || true
  systemctl disable zikriyondb.service >/dev/null 2>&1 || true
fi
exit 0
EOF
cat > "$S/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then
  rm -f /etc/zikriyondb/admin.key /etc/zikriyondb/zikriyon.json
  rmdir /etc/zikriyondb 2>/dev/null || true
  echo "ZikriyonDB: your data was NOT deleted. It is still in /var/lib/zikriyondb (remove it yourself if you are sure)."
fi
exit 0
EOF
build "$S" zikriyondb

# ---------------------------------------------------------- zikriyondb-relay
S="$TMP/relay"; install -d "$S/DEBIAN" "$S/usr/bin" "$S/lib/systemd/system"
install -m 0755 "$BIN/zikriyon-relay" "$S/usr/bin/zikriyon-relay"
for u in zikriyon-relay zikriyon-cloud; do
  sed 's#/usr/local/bin/#/usr/bin/#' "$ROOT/deploy/$u.service" > "$S/lib/systemd/system/$u.service"
done
docs "$S" zikriyondb-relay
cat > "$S/DEBIAN/control" <<EOF
Package: zikriyondb-relay
Version: $VERSION
Architecture: $ARCH
Maintainer: $MAINT
Section: net
Priority: optional
Recommends: caddy | nginx, certbot
Homepage: https://zikriyondb.zeaipc.in
Description: relay and cloud control plane for ZikriyonDB
 Gives every ZikriyonDB device a public HTTPS address through an outbound,
 TLS-protected tunnel, and (optionally) lets users create such addresses with a
 cloud key. For people who host their own relay.
 .
 Source-available under the Business Source License 1.1.
EOF
cat > "$S/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group zikriyon >/dev/null || groupadd --system zikriyon
  id zikriyon >/dev/null 2>&1 || useradd --system --gid zikriyon \
      --home-dir /var/lib/zikriyon-relay --no-create-home --shell /usr/sbin/nologin zikriyon
  install -d -o zikriyon -g zikriyon -m 0750 /var/lib/zikriyon-relay
  install -d -o root -g zikriyon -m 0750 /etc/zikriyon /etc/zikriyon/tls
  [ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
  echo "ZikriyonDB relay installed. Next: sudo -u zikriyon zikriyon-relay init --dir /var/lib/zikriyon-relay --domain phone.example.com"
  echo "then enable TLS and start it: https://zikriyondb.zeaipc.in"
fi
exit 0
EOF
cat > "$S/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl stop zikriyon-cloud.service zikriyon-relay.service >/dev/null 2>&1 || true
fi
exit 0
EOF
cat > "$S/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
exit 0
EOF
build "$S" zikriyondb-relay
