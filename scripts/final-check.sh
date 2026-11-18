#!/usr/bin/env bash
# ZikriyonDB production checklist (run on the VPS):  sudo bash scripts/final-check.sh [tunnel-subdomain]
RELAY=relay.zeaipc.in; SITE=zikriyondb.zeaipc.in; BASE=phone.zeaipc.in.net; SUB="${1:-}"
ok=0; bad=0; wn=0
pass(){ echo "  ✓ $1"; ok=$((ok+1)); }
fail(){ echo "  ✗ $1"; bad=$((bad+1)); }
warn(){ echo "  ⚠ $1"; wn=$((wn+1)); }
t(){ if eval "$2" >/dev/null 2>&1; then pass "$1"; else fail "$1"; fi; }
days_left(){ echo | openssl s_client -connect "$1:$2" -servername "$1" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | sed 's/notAfter=//' | { read -r d; [ -n "$d" ] && echo $(( ($(date -d "$d" +%s) - $(date +%s)) / 86400 )); }; }

echo "== Services =="
for s in caddy zikriyon-relay fail2ban; do t "$s running" "systemctl is-active --quiet $s"; done
for s in caddy zikriyon-relay; do t "$s starts on boot" "systemctl is-enabled --quiet $s"; done
for p in 80 443 7861; do t "port $p listening" "ss -ltn | grep -q ':$p '"; done
t "relay HTTP on loopback 8080" "ss -ltn | grep -q '127.0.0.1:8080'"
t "firewall allows 80 and 443" "ufw status | grep -E '^80|^443' | grep -q ALLOW"

echo "== Address and DNS =="
MYIP=$(curl -s -m 5 https://checkip.amazonaws.com | tr -d '[:space:]')
echo "     this server: ${MYIP:-unknown}"
for h in $RELAY $SITE "check-$RANDOM.$BASE"; do
  ip=$(dig +short @8.8.8.8 "$h" | tail -1)
  [ "$ip" = "$MYIP" ] && pass "$h -> $ip" || fail "$h -> ${ip:-nothing} (expected $MYIP)"
done
TOKEN=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
REGION=$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
[ -n "$REGION" ] && echo "     AWS region: $REGION   (for India users ap-south-1 = Mumbai is fastest)"
echo "     Elastic IP: check in AWS console (EC2 -> Elastic IPs); without it DNS breaks after a stop/start"

echo "== Certificates =="
for hp in "$RELAY 443" "$SITE 443" "$RELAY 7861"; do
  set -- $hp; d=$(days_left "$1" "$2")
  if [ -z "$d" ]; then fail "$1:$2 certificate not readable"
  elif [ "$d" -lt 14 ]; then fail "$1:$2 certificate expires in $d days"
  else pass "$1:$2 certificate valid for $d more days"; fi
done
o=$(echo | openssl s_client -connect $RELAY:7861 -tls1_3 -alpn zikriyon-tunnel/1 -servername $RELAY 2>&1)
echo "$o" | grep -q "Verify return code: 0" && pass "tunnel port: trusted certificate" || fail "tunnel port: certificate not trusted"
echo "$o" | grep -q "ALPN protocol: zikriyon-tunnel/1" && pass "tunnel port: TLS 1.3 + zikriyon-tunnel/1" || fail "tunnel port: TLS 1.3 / ALPN"
t "certbot renewal timer" "systemctl list-timers --all | grep -q certbot"
t "certbot dry-run renewal" "certbot renew --dry-run"
t "certbot deploy hook installed" "[ -x /etc/letsencrypt/renewal-hooks/deploy/zikriyon-relay.sh ]"
t "relay key is 640 (root + zikriyon only)" "[ \"\$(stat -c %a /etc/zikriyon/tls/relay-key.pem)\" = 640 ]"

echo "== Tunnel path =="
t "HTTPS tunnel upgrade answers 101" "curl -si --http1.1 -m 4 -H 'Connection: Upgrade' -H 'Upgrade: zikriyon-tunnel/1' https://$RELAY/zikriyon-tunnel | head -1 | grep -q 101"
t "relay front page" "curl -s -m 5 https://$RELAY/ | grep -q 'ZikriyonDB relay'"
echo "     relay health: $(curl -s -m 3 http://127.0.0.1:8080/__relay/health)"
if [ -n "$SUB" ]; then
  H=$SUB.$BASE
  t "certificate allowed for $H" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:8080/__relay/tls-allowed?domain=$H')\" = 200 ]"
  t "unknown names get no certificate" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:8080/__relay/tls-allowed?domain=nope-$RANDOM.$BASE')\" != 200 ]"
  t "/__relay/* is hidden from the internet" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -m 10 https://$H/__relay/health)\" = 404 ]"
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H 'Accept: text/html' https://$H/)
  case "$code" in
    200) pass "public page of $H is online (200)";;
    502) warn "$H: friendly offline page (502): start zikriyon on the phone";;
    *)   fail "$H answered HTTP $code";;
  esac
else
  warn "no tunnel given. Re-run:  sudo bash scripts/final-check.sh myshop"
fi

echo "== Website and host =="
t "$SITE answers 200" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' -m 8 https://$SITE)\" = 200 ]"
u=$(df --output=pcent / | tail -1 | tr -dc '0-9'); [ "${u:-100}" -lt 85 ] && pass "disk ${u}% used" || fail "disk ${u}% used"
[ "$(swapon --show | wc -l)" -gt 0 ] && pass "swap enabled" || warn "no swap (builds can run out of memory)"
t "daily backup job" "[ -x /etc/cron.daily/zikriyon-relay-backup ]"
ls /var/backups/zikriyon-relay/*.tgz >/dev/null 2>&1 && pass "a relay backup exists" || warn "no relay backup yet (the job runs daily)"
t "unattended upgrades enabled" "systemctl is-enabled --quiet unattended-upgrades"

echo "== Code =="
P=/opt/zikriyondb-src
newer=$(find $P/crates -name '*.rs' -newer /usr/local/bin/zikriyon-relay 2>/dev/null | head -1)
[ -z "$newer" ] && pass "installed relay is newer than the source" || warn "source changed after the installed binary was built: run the deploy block"
grep -rEq 'zk_(sec|tun|pub|ses)_[0-9a-f]{32,}' --exclude-dir=target --exclude-dir=.git $P && fail "real keys inside the project" || pass "no real keys inside the project"

echo; echo "Summary: $ok ok, $wn warnings, $bad failures"
[ "$bad" -eq 0 ]
