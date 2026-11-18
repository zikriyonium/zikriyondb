#!/usr/bin/env sh
# Adds an SPDX license line to every Rust file that does not have one yet.
set -eu
for f in $(find crates -name '*.rs'); do
  if ! head -n1 "$f" | grep -q 'SPDX-License-Identifier'; then
    sed -i '1i // SPDX-License-Identifier: BUSL-1.1' "$f"
  fi
done
echo "done"