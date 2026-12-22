#!/usr/bin/env bash
# TLS ends at `envelope proxy`: a tap on the client side sees only ciphertext, the
# proxy and the backend see the request, and the proxy can refuse attacks
# because it can read them. Ports: 17708 (proxy), 17709 (backend), 17710 (tap).
set -euo pipefail

cd "$(dirname "$0")/.."

for port in 17708 17709 17710; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $port is busy" >&2
    exit 1
  fi
done

work=$(mktemp -d)
pids=()
cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

go build -o "$work/envelope" ./cmd/envelope
"$work/envelope" ca -dir "$work/certs" >/dev/null

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
wait_for() { for _ in $(seq 1 50); do lsof -nP -iTCP:$1 -sTCP:LISTEN >/dev/null 2>&1 && return; sleep 0.1; done; echo "nothing listens on $1" >&2; exit 1; }

"$work/envelope" backend -listen 127.0.0.1:17709 >"$work/backend.out" 2>/dev/null &
pids+=($!)
"$work/envelope" proxy -cert "$work/certs/server.pem" -key "$work/certs/server.key" -backend http://127.0.0.1:17709 \
  -listen 127.0.0.1:17708 -inspect -waf >"$work/proxy.out" 2>"$work/proxy.err" &
pids+=($!)
"$work/envelope" tap -listen 127.0.0.1:17710 -target 127.0.0.1:17708 -save "$work/wire" >"$work/tap.out" 2>/dev/null &
pids+=($!)
wait_for 17709; wait_for 17708; wait_for 17710

echo "== a login through a tap, the proxy and a plain-HTTP backend"
page=$("$work/envelope" get -roots "$work/certs/ca.pem" -X POST -d 'user=bob&password=hunter2' https://localhost:17710/login)
case "$page" in *"X-Forwarded-For: 127.0.0.1"*"password=hunter2"*) ok "the backend received the form, with X-Forwarded-For" ;; *) echo "$page" | sed 's/^/     /'; bad "the backend's page" ;; esac
case "$page" in *"X-Envelope-Tls: TLSv1.3 "*) ok "the backend was told the TLS version and suite" ;; *) bad "no X-Envelope-Tls" ;; esac
grep -q hunter2 "$work/proxy.out" && ok "the proxy could read the request (-inspect)" || bad "the proxy's inspect output lacks it"
grep -q hunter2 "$work/backend.out" && ok "the backend logged it in the clear" || bad "the backend's log lacks it"
sleep 0.3
if grep -aq hunter2 "$work"/wire-*.bin; then bad "the secret crossed the wire in the clear"; else ok "the tap on the client side saw ciphertext only ($(cat "$work"/wire-*-c2s.bin | wc -c | tr -d ' ') bytes from the client)"; fi

echo "== the proxy refuses what it can now read"
for path in '/files/%2e%2e/%2e%2e/etc/passwd' "/item?id=1%27%20or%201=1" '/search?q=%3Cscript%3Ealert(1)%3C/script%3E'; do
  out=$("$work/envelope" get -i -roots "$work/certs/ca.pem" "https://localhost:17708$path" 2>&1 || true)
  case "$out" in *"403 Forbidden"*) ok "refused $path" ;; *) bad "$path was not refused: $out" ;; esac
done
grep -q "GET /files" "$work/backend.out" && bad "a refused request reached the backend" || ok "none of them reached the backend"

echo "== the client never falls back to plain HTTP"
if "$work/envelope" get -roots "$work/certs/ca.pem" http://localhost:17709/ >/dev/null 2>&1; then bad "get fetched http://"; else ok "get refuses http://, so nothing here sends the secret in the clear by accident"; fi

exit $fail
