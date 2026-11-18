#!/usr/bin/env bash
# Release build: static binaries, tarball, .deb packages (+ publish on THIS machine).
#   scripts/release.sh             build and test only (files in dist/<version>/)
#   scripts/release.sh --publish   also update the APT repo and the download folder
set -euo pipefail
cd "$(dirname "$0")/.."
PUBLISH=0; [ "${1:-}" = "--publish" ] && PUBLISH=1
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
case "$(uname -m)" in
  x86_64)  TARGET=x86_64-unknown-linux-musl;  ARCH=amd64 ;;
  aarch64) TARGET=aarch64-unknown-linux-musl; ARCH=arm64 ;;
  *) echo "unsupported build machine: $(uname -m)"; exit 1 ;;
esac
export PATH="$HOME/.cargo/bin:$PATH"
T="${TARGET//-/_}"; export "CC_$T=musl-gcc"; export "CARGO_TARGET_${T^^}_LINKER=musl-gcc"
echo "== ZikriyonDB $VERSION ($ARCH) =="
rustup target add "$TARGET" >/dev/null
cargo build --release --locked --target "$TARGET" -p zdb-server -p zdb-relay
TD=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import sys,json;print(json.load(sys.stdin)["target_directory"])')
BIN="$TD/$TARGET/release"
strip --strip-all "$BIN/zikriyon" "$BIN/zikriyon-relay" 2>/dev/null || true
file "$BIN/zikriyon" | grep -Eq 'statically linked|static-pie' || { echo "ERROR: the binary is not static"; exit 1; }
echo "== smoke test of the release binary =="
bash scripts/smoke.sh "$BIN/zikriyon"

DIST="dist/$VERSION"; rm -rf "$DIST"; mkdir -p "$DIST"
ST="$(mktemp -d)"; trap 'rm -rf "$ST"' EXIT
install -m 0755 "$BIN/zikriyon" "$BIN/zikriyon-relay" "$ST/"
cp LICENSE NOTICE README.md "$ST/" 2>/dev/null || cp LICENSE NOTICE "$ST/"
tar -czf "$DIST/zikriyondb-$VERSION-linux-$ARCH.tar.gz" -C "$ST" .
bash scripts/build-deb.sh "${VERSION/-/~}" "$ARCH" "$BIN" "$DIST"
( cd "$DIST" && sha256sum ./* > SHA256SUMS.local )
ls -lh "$DIST"

if [ "$PUBLISH" = 1 ]; then
  echo "== publishing =="
  APT=/var/www/zikriyondb/apt; DL=/var/www/zikriyondb/download
  KEYID=$(sed -n 's/^SignWith: //p' /srv/apt/conf/distributions)
  reprepro -b /srv/apt --outdir "$APT" -A "$ARCH" remove stable zikriyondb zikriyondb-relay >/dev/null 2>&1 || true
  for d in "$DIST"/*.deb; do reprepro -b /srv/apt --outdir "$APT" includedeb stable "$d"; done
  gpg --export "$KEYID" > "$APT/zeaipc.gpg"
  cp "$DIST"/*.tar.gz "$DL/"
  ( cd "$DL" && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS && gpg --batch --yes --armor --detach-sign SHA256SUMS && echo "$VERSION" > LATEST )
  install -m 0644 scripts/install-linux.sh /var/www/zikriyondb/install.sh
  install -m 0644 deploy/site/index.html /var/www/zikriyondb/index.html
  echo "published $VERSION"
fi
