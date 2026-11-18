#!/bin/sh
# Runs after every successful issue/renewal of the relay certificate.
set -eu
src="${RENEWED_LINEAGE:-/etc/letsencrypt/live/relay.zeaipc.in}"
dst=/etc/zikriyon/tls
install -m 640 -o root -g zikriyon "$src/privkey.pem"   "$dst/relay-key.pem.new"
install -m 644 -o root -g zikriyon "$src/fullchain.pem" "$dst/relay-cert.pem.new"
# key first, then cert; the relay ignores a half-replaced pair and retries
mv -f "$dst/relay-key.pem.new"  "$dst/relay-key.pem"
mv -f "$dst/relay-cert.pem.new" "$dst/relay-cert.pem"