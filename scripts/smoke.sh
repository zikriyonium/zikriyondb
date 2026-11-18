#!/usr/bin/env sh
# End-to-end smoke test. Starts its own server in a temporary directory and
# exercises the API with curl.
# Usage:  scripts/smoke.sh [path/to/zikriyon]
set -u

BIN="${1:-zikriyon}"
PORT="${PORT:-17860}"
URL="http://127.0.0.1:$PORT"
DIR="$(mktemp -d)"
PASSES=0
FAILS=0
SERVER_PID=""

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  rm -rf "$DIR"
}
trap cleanup EXIT

check() { # name, expected text, actual text
  if printf '%s' "$3" | grep -qF -- "$2"; then
    PASSES=$((PASSES + 1)); echo "ok   - $1"
  else
    FAILS=$((FAILS + 1)); echo "FAIL - $1"; echo "       expected: $2"; echo "       got:      $3"
  fi
}

call() { # key, path, json body
  curl -s "$URL$2" -H "Authorization: Bearer $1" -d "$3"
}

token_of() { sed -n 's/.*"token":"\([^"]*\)".*/\1/p'; }

CFG="$DIR/zikriyon.json"
ADMIN="$("$BIN" init --dir "$DIR" --listen "127.0.0.1:$PORT" | grep -o 'zk_sec_[0-9a-f]*' | head -n1)"
APP="$("$BIN" add-key --config "$CFG" --name web --role app | grep -o 'zk_pub_[0-9a-f]*' | head -n1)"
"$BIN" policy set --config "$CFG" --table notes --owner-column user_id >/dev/null

"$BIN" serve --config "$CFG" >"$DIR/server.log" 2>&1 &
SERVER_PID=$!
i=0
while [ "$i" -lt 60 ]; do
  curl -s "$URL/v1/health" >/dev/null 2>&1 && break
  i=$((i + 1)); sleep 0.2
done

check "health" '"status":"ok"' "$(curl -s "$URL/v1/health")"
check "studio page" 'ZikriyonDB Studio' "$(curl -s "$URL/studio")"
check "anonymous requests are refused" 'unauthorized' "$(curl -s "$URL/v1/query" -d '{"sql":"SELECT 1"}')"

check "create notes table" '"rows_affected":0' "$(call "$ADMIN" /v1/query '{"sql":"CREATE TABLE notes (id INT PRIMARY KEY AUTOINCREMENT, user_id INT NOT NULL, body TEXT NOT NULL, created DATETIME DEFAULT NOW())"}')"
check "create users table" '"rows_affected":0' "$(call "$ADMIN" /v1/query '{"sql":"CREATE TABLE people (id INT PRIMARY KEY, name TEXT)"}')"
check "seed people" '"rows_affected":1' "$(call "$ADMIN" /v1/query "{\"sql\":\"INSERT INTO people (id, name) VALUES (1, 'x')\"}")"

ALICE_RESP="$(call "$APP" /v1/auth/signup '{"email":"alice@example.com","password":"correct horse battery"}')"
BOB_RESP="$(call "$APP" /v1/auth/signup '{"email":"bob@example.com","password":"another long password"}')"
ALICE="$(printf '%s' "$ALICE_RESP" | token_of)"
BOB="$(printf '%s' "$BOB_RESP" | token_of)"
check "alice signed up" 'zk_ses_' "$ALICE_RESP"
check "bob signed up" 'zk_ses_' "$BOB_RESP"
check "duplicate email is refused" 'email_taken' "$(call "$APP" /v1/auth/signup '{"email":"alice@example.com","password":"correct horse battery"}')"
check "wrong password is refused" 'invalid_credentials' "$(call "$APP" /v1/auth/login '{"email":"alice@example.com","password":"nope nope nope"}')"
check "login works" 'zk_ses_' "$(call "$APP" /v1/auth/login '{"email":"alice@example.com","password":"correct horse battery"}')"

call "$ALICE" /v1/query '{"sql":"INSERT INTO notes (body) VALUES (?)","params":["alice note"]}' >/dev/null
call "$BOB" /v1/query '{"sql":"INSERT INTO notes (body) VALUES (?)","params":["bob note"]}' >/dev/null

check "alice sees her own note" '"rows":[["alice note"]]' "$(call "$ALICE" /v1/query '{"sql":"SELECT body FROM notes"}')"
check "bob sees only his note" '"rows":[["bob note"]]' "$(call "$BOB" /v1/query '{"sql":"SELECT body FROM notes"}')"
check "a crafted WHERE cannot reach other rows" '"rows":[["alice note"]]' "$(call "$ALICE" /v1/query '{"sql":"SELECT body FROM notes WHERE 1 = 1 OR user_id = 999"}')"
check "alice cannot delete bob's note" '"rows_affected":0' "$(call "$ALICE" /v1/query "{\"sql\":\"DELETE FROM notes WHERE body = 'bob note'\"}")"
check "users cannot read other tables" 'forbidden' "$(call "$ALICE" /v1/query '{"sql":"SELECT * FROM people"}')"
check "users cannot read system tables" 'forbidden' "$(call "$ALICE" /v1/query '{"sql":"SELECT * FROM _zk_users"}')"
check "users cannot change the schema" 'forbidden' "$(call "$ALICE" /v1/query '{"sql":"DROP TABLE notes"}')"
check "the app key cannot read data" 'forbidden' "$(call "$APP" /v1/query '{"sql":"SELECT * FROM notes"}')"
check "admin sees both notes" 'alice note' "$(call "$ADMIN" /v1/query '{"sql":"SELECT body FROM notes ORDER BY id"}')"

check "join works" '"rows":[["alice note"]' "$(call "$ADMIN" /v1/query '{"sql":"SELECT n.body FROM notes n JOIN people p ON p.id = n.id ORDER BY n.id"}')"

check "backup" '"name":"zikriyon-' "$(curl -s -X POST "$URL/v1/admin/backup" -H "Authorization: Bearer $ADMIN")"
check "backups are listed" '"backups":[{' "$(curl -s "$URL/v1/admin/backups" -H "Authorization: Bearer $ADMIN")"
check "integrity check" '"ok":true' "$(curl -s "$URL/v1/admin/check" -H "Authorization: Bearer $ADMIN")"
check "sessions cannot use admin endpoints" 'not_found' "$(curl -s -X POST "$URL/v1/admin/backup" -H "Authorization: Bearer $ALICE")"

echo
echo "$PASSES passed, $FAILS failed"
[ "$FAILS" -eq 0 ]