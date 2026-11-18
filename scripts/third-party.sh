#!/usr/bin/env sh
# Lists every Rust dependency with its license.
set -eu
cargo metadata --format-version 1 \
  | jq -r '.packages[] | select(.source != null) | "\(.name) \(.version)  \(.license // "see the crate")"' \
  | sort -u > THIRD_PARTY_LICENSES.txt
echo "Wrote THIRD_PARTY_LICENSES.txt ($(wc -l < THIRD_PARTY_LICENSES.txt) crates)"