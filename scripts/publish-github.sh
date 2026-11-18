#!/usr/bin/env bash
# Publish the APT repo + downloads + installer to GitHub Pages (no VPS needed).
#   scripts/publish-github.sh owner/repo
set -euo pipefail
REPO=${1:?usage: publish-github.sh owner/repo}
cd "$(dirname "$0")/.."
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
DIST="dist/$V"
[ -d "$DIST" ] || { echo "ERROR: $DIST missing — run scripts/release.sh first"; exit 1; }

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
if git clone -q --depth 1 -b gh-pages "https://github.com/$REPO.git" "$W" 2>/dev/null; then
  echo "using existing gh-pages branch"
else
  rm -rf "$W"; mkdir -p "$W"
  git -C "$W" init -q -b gh-pages
  git -C "$W" remote add origin "https://github.com/$REPO.git"
fi

KEYID=$(sed -n 's/^SignWith: //p' /srv/apt/conf/distributions)
ARCH=$(dpkg --print-architecture)
reprepro -b /srv/apt --outdir "$W/apt" -A "$ARCH" remove stable zikriyondb zikriyondb-relay >/dev/null 2>&1 || true
for d in "$DIST"/*.deb; do reprepro -b /srv/apt --outdir "$W/apt" includedeb stable "$d" >/dev/null; done
gpg --export "$KEYID" > "$W/apt/zeaipc.gpg"

mkdir -p "$W/download"
cp "$DIST"/*.tar.gz "$W/download/"
( cd "$W/download" \
  && sha256sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS \
  && gpg --batch --yes --armor --detach-sign SHA256SUMS \
  && echo "$V" > LATEST )

install -m 0755 scripts/install-linux.sh "$W/install.sh"
install -m 0644 deploy/site/index.html "$W/index.html"
if [ -n "${PAGES_DOMAIN:-}" ]; then printf '%s\n' "$PAGES_DOMAIN" > "$W/CNAME"; fi
: > "$W/.nojekyll"

git -C "$W" add -A
git -C "$W" -c user.name="ZEAIPC" -c user.email="founder@zeaipc.info" commit -q -m "release $V" || true
git -C "$W" push -q origin gh-pages
echo "published $V to gh-pages of $REPO"
