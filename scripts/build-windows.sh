#!/usr/bin/env bash
# Build ZikriyonDB.exe (single static file) and optionally the MSIX package.
#   bash scripts/build-windows.sh          # exe only -> dist/windows/ZikriyonDB.exe
#   MSIX=1 bash scripts/build-windows.sh   # also lays out dist/msix/ for makeappx
set -euo pipefail
cd "$(dirname "$0")/.."

T=x86_64-pc-windows-gnu
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)

command -v x86_64-w64-mingw32-gcc >/dev/null || { echo "ERROR: sudo apt-get install -y gcc-mingw-w64-x86-64"; exit 1; }
rustup target add "$T" >/dev/null 2>&1 || true

RUSTFLAGS="-C target-feature=+crt-static" \
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
  cargo build --release --target "$T" -p zdb-server --bin zikriyondb

OUT=dist/windows; mkdir -p "$OUT"
cp "target/$T/release/zikriyondb.exe" "$OUT/ZikriyonDB.exe"
echo
echo "built $OUT/ZikriyonDB.exe  ($V)"
ls -lh "$OUT/ZikriyonDB.exe"
echo "DLL dependencies (Windows system DLLs only, please):"
x86_64-w64-mingw32-objdump -p "$OUT/ZikriyonDB.exe" | grep 'DLL Name' | sort -u

if [ "${MSIX:-0}" = 1 ]; then
  M=dist/msix; rm -rf "$M"; mkdir -p "$M"
  cp "$OUT/ZikriyonDB.exe" "$M/"
  cp -r packaging/windows/Assets "$M/"
  cp packaging/windows/Package.appxmanifest "$M/"
  # MSIX versions are four numeric parts: 0.1.0 -> 0.1.0.0
  MV=$(echo "$V" | sed 's/-.*//' | awk -F. '{printf "%d.%d.%d.0", $1, $2, $3}')
  sed -i "s|<Identity\(.*\)Version=\"[0-9.]*\"|<Identity\1Version=\"$MV\"|" "$M/Package.appxmanifest"
  echo
  echo "MSIX layout ready: $M (version $MV)"
  echo "Pack it on a machine with the Windows SDK:"
  echo "  makeappx pack /d dist/msix /p dist/ZikriyonDB_${V}_x64.msix"
fi
