#!/usr/bin/env sh
# Builds ZikriyonDB (release) and installs `zikriyon` and `zikriyon-relay`.
#
#   scripts/install.sh                                -> installs into ~/bin
#   ZIKRIYON_BIN=/usr/local/bin scripts/install.sh    -> installs there
#
# $PREFIX is deliberately not used: Termux sets it to its own system folder.
set -eu
cd "$(dirname "$0")/.."

DEST="${ZIKRIYON_BIN:-$HOME/bin}"
mkdir -p "$DEST"

cargo build --release -p zdb-server -p zdb-relay

TARGET_DIR=$(cargo metadata --format-version 1 --no-deps \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
if [ -z "$TARGET_DIR" ]; then
  echo "cannot find cargo's target directory" >&2
  exit 1
fi

for bin in zikriyon zikriyon-relay; do
  src="$TARGET_DIR/release/$bin"
  [ -x "$src" ] || { echo "build output missing: $src" >&2; exit 1; }
  install -m 755 "$src" "$DEST/$bin.new"
  mv -f "$DEST/$bin.new" "$DEST/$bin"     # replaces a running binary safely
done
echo "Installed zikriyon and zikriyon-relay into $DEST"

case ":$PATH:" in
  *":$DEST:"*) ;;
  *) echo "Note: $DEST is not in your PATH. Add to ~/.bashrc:  export PATH=\"$DEST:\$PATH\"" ;;
esac

for bin in zikriyon zikriyon-relay; do
  found=$(command -v "$bin" 2>/dev/null || true)
  if [ -n "$found" ] && [ "$found" != "$DEST/$bin" ]; then
    echo "WARNING: your shell runs $found, not $DEST/$bin"
  fi
done