#!/usr/bin/env bash
# Runs `envelope get`, Envelope's own TLS client, against Envelope's server
# (with and without mutual TLS) and against OpenSSL's s_server, and checks
# what each side saw. Ports: 17706 (envelope serve), 17707 (openssl s_server).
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
"$work/envelope" ca -dir "$work/certs" -client >/dev/null

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
wait_for() { for _ in $(seq 1 50); do lsof -nP -iTCP:$1 -sTCP:LISTEN >/dev/null 2>&1 && return; sleep 0.1; done; echo "nothing listens on $1" >&2; exit 1; }
stop_last() { kill "${pids[${#pids[@]}-1]}" 2>/dev/null || true; wait "${pids[${#pids[@]}-1]}" 2>/dev/null || true; unset 'pids[${#pids[@]}-1]'; }

echo "== envelope get against envelope serve"
"$work/envelope" serve -cert "$work/certs/server.pem" -key "$work/certs/server.key" -listen 127.0.0.1:17706 \
  -keylog "$work/server.keys" >"$work/serve.out" 2>/dev/null &
pids+=($!)
wait_for 17706
report=$("$work/envelope" get -v -roots "$work/certs/ca.pem" -keylog "$work/client.keys" https://localhost:17706/ 2>&1 >/dev/null || true)
case "$report" in *"verified by hand"*"HTTP/1.1 200 OK"*) ok "the page came back, and the chain was verified by hand" ;; *) bad "get -v: $report" ;; esac
n=0; missing=0
while read -r line; do n=$((n + 1)); grep -qxF "$line" "$work/client.keys" || missing=$((missing + 1)); done <"$work/server.keys"
if [ "$n" = 4 ] && [ "$missing" = 0 ]; then ok "client and server derived the same four traffic secrets"; else bad "$missing of $n secrets differ"; fi
if "$work/envelope" get https://localhost:17706/ >/dev/null 2>&1; then bad "an unknown CA was trusted"; else ok "an unknown CA is refused (the system roots do not hold this CA)"; fi
if "$work/envelope" get -roots "$work/certs/ca.pem" https://127.0.0.1:17706/ 2>&1 >/dev/null | grep -q .; then bad "the address is in the certificate"; else ok "the address in the certificate matches"; fi
"$work/envelope" get -roots "$work/certs/ca.pem" -o "$work/big.bin" "https://localhost:17706/big?n=6000000"
[ "$(wc -c <"$work/big.bin" | tr -d ' ')" = 6000000 ] && ok "6 MB downloaded" || bad "the download is short"
stop_last

echo "== mutual TLS"
"$work/envelope" serve -cert "$work/certs/server.pem" -key "$work/certs/server.key" -listen 127.0.0.1:17706 \
  -clientca "$work/certs/ca.pem" -clientauth require >"$work/serve.out" 2>/dev/null &
pids+=($!)
wait_for 17706
page=$("$work/envelope" get -roots "$work/certs/ca.pem" -cert "$work/certs/client.pem" -key "$work/certs/client.key" https://localhost:17706/ || true)
case "$page" in *'client certificate   "client"'*) ok "the server saw our client certificate" ;; *) bad "no client certificate on the page: $page" ;; esac
if "$work/envelope" get -roots "$work/certs/ca.pem" https://localhost:17706/ >/dev/null 2>&1; then bad "a client with no certificate was served"; else ok "a client with no certificate is refused"; fi
stop_last

echo "== envelope get against openssl s_server"
openssl s_server -accept 127.0.0.1:17707 -cert "$work/certs/server.pem" -key "$work/certs/server.key" -tls1_3 -www -quiet \
  -keylogfile "$work/openssl.keys" >"$work/s_server.out" 2>&1 &
pids+=($!)
wait_for 17707
report=$("$work/envelope" get -v -roots "$work/certs/ca.pem" -keylog "$work/ours.keys" https://localhost:17707/ 2>&1 | head -50 || true)
case "$report" in *"Cipher is TLS_AES_128_GCM_SHA256"*|*"* verified by hand"*) ok "OpenSSL's server answered our client" ;; *) bad "s_server: $report" ;; esac
sleep 0.3
n=0; missing=0
while read -r line; do n=$((n + 1)); grep -qxF "$line" "$work/openssl.keys" || missing=$((missing + 1)); done <"$work/ours.keys"
if [ "$n" = 4 ] && [ "$missing" = 0 ]; then ok "OpenSSL logged the four secrets we derived"; else bad "$missing of $n secrets are not in OpenSSL's log"; fi

if [ -n "${ENVELOPE_NETWORK:-}" ]; then
  echo "== real sites"
  for site in example.com www.cloudflare.com github.com www.google.com; do
    out=$("$work/envelope" get -v https://$site/ 2>&1 >/dev/null || true)
    if grep -q "verified by hand" <<<"$out"; then ok "$site: fetched, chain verified against the system roots"; else bad "$site"; fi
  done
fi
exit $fail
