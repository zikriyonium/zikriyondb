#!/usr/bin/env bash
# Crash / torn-write / disk-full / bulk tests for ZikriyonDB.
#   bash scripts/test-stress.sh crash      kill -9 in the middle of writes
#   bash scripts/test-stress.sh torn       truncated WAL, then recovery
#   bash scripts/test-stress.sh disk       fill the disk (needs root)
#   bash scripts/test-stress.sh bulk [N]   insert N rows (default 200000), then verify
#   bash scripts/test-stress.sh all
set -u
BIN=${BIN:-$(command -v zikriyon || echo ./target/x86_64-unknown-linux-musl/release/zikriyon)}
PORT=${PORT:-17960}
URL="http://127.0.0.1:$PORT"
DIR=$(mktemp -d)
PASS=0; FAIL=0; PID=""
ok()  { PASS=$((PASS+1)); echo "PASS - $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL - $1"; echo "       $2"; }
finish() { echo; echo "$PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]; }
cleanup() { [ -n "$PID" ] && kill -9 "$PID" 2>/dev/null; rm -rf "$DIR"; }
trap cleanup EXIT

js() { python3 -c 'import json,sys;print(json.dumps({"sql":sys.argv[1]}))' "$1"; }
sql() { curl -s -m 30 -X POST "$URL/v1/query" -H "Authorization: Bearer $KEY" \
        -H 'Content-Type: application/json' -d "$(js "$1")"; }
start() { "$BIN" serve --config "$DIR/zikriyon.json" >>"$DIR/log" 2>&1 & PID=$!
  for _ in $(seq 1 100); do curl -s -m 1 "$URL/v1/health" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
stop9() { [ -n "$PID" ] && kill -9 "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }
stopq() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; PID=""; }
check() { "$BIN" check --config "$DIR/zikriyon.json" 2>&1 | tail -2; }
chk() { # name
  local o; o=$(check)
  if echo "$o" | grep -q 'OK:'; then ok "$1"; else bad "$1" "$o"; fi
}

init() {
  KEY=$("$BIN" init --dir "$DIR" --listen "127.0.0.1:$PORT" 2>&1 | grep -o 'zk_sec_[0-9a-f]*' | head -1)
  [ -n "$KEY" ] || { echo "init failed"; exit 1; }
  start || { echo "server did not start: $(tail -3 "$DIR/log")"; exit 1; }
  sql "CREATE TABLE t (id INT PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)" >/dev/null
}

t_crash() {
  echo "== crash: kill -9 during writes =="
  sql "INSERT INTO t (body) VALUES ('seed')" >/dev/null
  ( for i in $(seq 1 500); do sql "INSERT INTO t (body) VALUES ('crash-$i')" >/dev/null; done ) &
  W=$!; sleep 0.4; stop9; wait "$W" 2>/dev/null
  start || { bad "restart after kill -9" "$(tail -3 "$DIR/log")"; return; }
  ok "server restarted after kill -9"
  R=$(sql "SELECT COUNT(*) FROM t"); echo "       $R"
  echo "$R" | grep -q '"rows":\[\[' && ok "table readable after crash" || bad "table readable after crash" "$R"
  stopq
  chk "integrity check clean"
  start || bad "restart after check" "$(tail -3 "$DIR/log")"
}

t_torn() {
  echo "== torn write: truncate the WAL, then recover =="
  sql "INSERT INTO t (body) VALUES ('before-torn')" >/dev/null
  stopq
  W=$(ls "$DIR"/*.wal 2>/dev/null | head -1)
  if [ -z "$W" ]; then echo "       (no .wal file — skipped)"; return; fi
  SZ=$(wc -c < "$W"); truncate -s $(( SZ > 4096 ? SZ - 4096 : 0 )) "$W"
  echo "       truncated $(basename "$W") from $SZ bytes"
  if start; then ok "server started with a torn WAL"; else bad "server started with a torn WAL" "$(tail -3 "$DIR/log")"; return; fi
  R=$(sql "SELECT COUNT(*) FROM t"); echo "       $R"
  echo "$R" | grep -q '"rows":\[\[' && ok "table readable after torn WAL" || bad "table readable after torn WAL" "$R"
  stopq
  chk "integrity check after torn WAL"
}

t_disk() {
  echo "== disk full =="
  if [ "$(id -u)" -ne 0 ]; then echo "       (needs root — run with sudo, skipped)"; return; fi
  MNT="$DIR/full"; mkdir -p "$MNT"
  mount -t tmpfs -o size=8m tmpfs "$MNT" 2>/dev/null || { echo "       (cannot mount tmpfs, skipped)"; return; }
  D2="$MNT/db"; K2=$("$BIN" init --dir "$D2" --listen 127.0.0.1:$((PORT+1)) 2>&1 | grep -o 'zk_sec_[0-9a-f]*' | head -1)
  "$BIN" serve --config "$D2/zikriyon.json" >>"$D2/log" 2>&1 & P2=$!
  sleep 1
  curl -s -X POST "http://127.0.0.1:$((PORT+1))/v1/query" -H "Authorization: Bearer $K2" \
    -H 'Content-Type: application/json' -d "$(js "CREATE TABLE big (id INT PRIMARY KEY AUTOINCREMENT, body TEXT)")" >/dev/null
  BIG=$(head -c 40000 /dev/zero | tr '\0' 'x')
  OUT=""
  for i in $(seq 1 400); do
    R=$(curl -s -m 15 -X POST "http://127.0.0.1:$((PORT+1))/v1/query" -H "Authorization: Bearer $K2" \
        -H 'Content-Type: application/json' -d "{\"sql\":\"INSERT INTO big (body) VALUES ('$BIG')\"}")
    case "$R" in
      *'"error"'*)
        case "$R" in *empty_body*) ;; *) OUT="$R"; break ;; esac ;;
    esac
  done
  kill "$P2" 2>/dev/null; wait "$P2" 2>/dev/null
  if [ -n "$OUT" ]; then ok "disk full reported as an error, not a crash"; echo "       $OUT" | cut -c1-200
  else bad "disk full reported as an error" "40 inserts went through on an 8 MB fs — the test is too small"; fi
  C=$("$BIN" check --config "$D2/zikriyon.json" 2>&1 | tail -2)
  echo "       after restart: $C"
  umount "$MNT" 2>/dev/null
}

t_bulk() {
  local N=${1:-200000}
  echo "== bulk: $N rows =="
  local START; START=$(date +%s)
  local i=0
  while [ "$i" -lt "$N" ]; do
    local stmts=""; local k=0
    while [ "$k" -lt 100 ] && [ $((i+k)) -lt "$N" ]; do
      stmts="$stmts{\"sql\":\"INSERT INTO t (body) VALUES ('row-$((i+k))')\"},"; k=$((k+1))
    done
    curl -s -m 120 -X POST "$URL/v1/batch" -H "Authorization: Bearer $KEY" \
      -H 'Content-Type: application/json' -d "{\"statements\":[${stmts%,}]}" >/dev/null
    i=$((i+100))
  done
  local SECS=$(( $(date +%s) - START ))
  echo "       inserted in ${SECS}s"
  local R; R=$(sql "SELECT COUNT(*) FROM t"); echo "       $R"
  echo "$R" | grep -q "\"rows\":\[\[$N\]\]" && ok "count matches ($N)" || bad "count matches ($N)" "$R"
  local T0; T0=$(date +%s%N)
  sql "SELECT body FROM t WHERE id = $((N/2))" >/dev/null
  echo "       point lookup: $(( ($(date +%s%N) - T0) / 1000000 )) ms"
  echo "       db size: $(du -sh "$DIR" | cut -f1)"
  stopq
  chk "integrity after bulk"
  start || bad "restart after bulk" "$(tail -3 "$DIR/log")"
}

case "${1:-all}" in
  crash) init; t_crash ;;
  torn)  init; t_torn ;;
  disk)  t_disk ;;
  bulk)  init; t_bulk "${2:-200000}" ;;
  all)   init; t_crash; t_torn; t_bulk "${2:-200000}" ;;
  *) echo "usage: $0 crash|torn|disk|bulk|all [rows]"; exit 2 ;;
esac
finish
