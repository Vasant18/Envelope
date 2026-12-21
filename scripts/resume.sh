#!/usr/bin/env bash
# Resumption between Envelope's client and server, and with OpenSSL: each
# check connects several times and looks at what the later connections were. Ports: 17706 (envelope serve), 17707 (openssl s_server).
set -euo pipefail

cd "$(dirname "$0")/.."

for port in 17706 17707; do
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
stop_last() { kill "${pids[${#pids[@]}-1]}" 2>/dev/null || true; wait "${pids[${#pids[@]}-1]}" 2>/dev/null || true; unset 'pids[${#pids[@]}-1]'; }

echo "== envelope resume against envelope serve"
"$work/envelope" serve -cert "$work/certs/server.pem" -key "$work/certs/server.key" -listen 127.0.0.1:17706 \
  -keylog "$work/server.keys" >"$work/serve.out" 2>/dev/null &
pids+=($!)
wait_for 17706
table=$("$work/envelope" resume -n 4 -roots "$work/certs/ca.pem" https://localhost:17706/)
echo "$table" | sed 's/^/     /'
full=$(echo "$table" | awk '$1 ~ /^[0-9]+$/ && $2 == "full"' | wc -l | tr -d ' ')
resumed=$(echo "$table" | awk '$1 ~ /^[0-9]+$/ && $2 == "resumed"' | wc -l | tr -d ' ')
[ "$full" = 1 ] && [ "$resumed" = 3 ] && ok "one full handshake, then three resumptions" || bad "$full full and $resumed resumed"
[ "$(grep -c resumed "$work/serve.out")" = 3 ] && ok "the server logged three resumed connections" || bad "the server's log: $(cat "$work/serve.out")"
stop_last

echo "== a server with tickets off"
"$work/envelope" serve -cert "$work/certs/server.pem" -key "$work/certs/server.key" -listen 127.0.0.1:17706 -tickets=false >/dev/null 2>&1 &
pids+=($!)
wait_for 17706
out=$("$work/envelope" resume -n 3 -roots "$work/certs/ca.pem" https://localhost:17706/)
case "$out" in *"no connection resumed"*) ok "no tickets, no resumption, and the fetches still work" ;; *) bad "$out" ;; esac
stop_last

if command -v openssl >/dev/null 2>&1; then
  echo "== envelope resume against openssl s_server"
  openssl s_server -accept 127.0.0.1:17707 -cert "$work/certs/server.pem" -key "$work/certs/server.key" -tls1_3 -www -quiet >/dev/null 2>&1 &
  pids+=($!)
  wait_for 17707
  out=$("$work/envelope" resume -n 3 -roots "$work/certs/ca.pem" https://localhost:17707/)
  [ "$(echo "$out" | awk '$1 ~ /^[0-9]+$/ && $2 == "resumed"' | wc -l | tr -d ' ')" = 2 ] && ok "OpenSSL's tickets resume with our client" || bad "$out"
  stop_last
fi

if [ -n "${ENVELOPE_NETWORK:-}" ]; then
  echo "== real sites"
  for site in https://www.cloudflare.com/ https://www.google.com/ https://en.wikipedia.org/; do
    out=$("$work/envelope" resume -n 3 "$site" 2>&1 || true)
    [ "$(echo "$out" | awk '$1 ~ /^[0-9]+$/ && $2 == "resumed"' | wc -l | tr -d ' ')" = 2 ] && ok "$site resumes" || bad "$site: $out"
  done
fi

exit $fail
