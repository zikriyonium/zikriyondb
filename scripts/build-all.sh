#!/usr/bin/env bash
# Clean build of BOTH architectures. arm64 is static-PIE so Termux/Android runs it.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
[ -n "$V" ] || { echo "ERROR: version not found in Cargo.toml"; exit 1; }
D="dist/$V"; rm -rf dist target; mkdir -p "$D"
TD=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import sys,json;print(json.load(sys.stdin)["target_directory"])')
echo "== ZikriyonDB $V =="

echo "== amd64 =="
rustup target add x86_64-unknown-linux-musl >/dev/null
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl -p zdb-server -p zdb-relay
A="$TD/x86_64-unknown-linux-musl/release"

echo "== arm64 (static PIE) =="
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pie -C link-arg=-pie" \
  cross build --release --locked --target aarch64-unknown-linux-musl -p zdb-server -p zdb-relay
B="$TD/aarch64-unknown-linux-musl/release"

strip --strip-all "$A/zikriyon" "$A/zikriyon-relay" "$B/zikriyon" "$B/zikriyon-relay" 2>/dev/null || true
T=$(readelf -h "$B/zikriyon" | awk '/Type:/{print $2}')
echo "arm64 ELF type: $T"
[ "$T" = DYN ] || { echo "ERROR: arm64 is not PIE — Android/Termux will refuse it"; exit 1; }
file "$A/zikriyon" "$B/zikriyon"

echo "== smoke test (amd64) =="
bash scripts/smoke.sh "$A/zikriyon"

echo "== packages =="
mk() { s=$(mktemp -d); install -m0755 "$1/zikriyon" "$1/zikriyon-relay" "$s/"; cp LICENSE NOTICE README.md "$s/" 2>/dev/null || cp LICENSE NOTICE "$s/"; tar -czf "$D/zikriyondb-$V-linux-$2.tar.gz" -C "$s" .; rm -rf "$s"; }
mk "$A" amd64
mk "$B" arm64
DV="${V/-/\~}"
bash scripts/build-deb.sh "$DV" amd64 "$A" "$D"
bash scripts/build-deb.sh "$DV" arm64 "$B" "$D"
( cd "$D" && sha256sum ./* > SHA256SUMS )
ls -lh "$D"
