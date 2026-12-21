#!/usr/bin/env bash
# Runs real curl and OpenSSL against `envelope serve` and checks the answers.
# The server writes its traffic secrets to a key log; OpenSSL writes its own.
# A secret that appears in both, to the last digit, was derived from the same
# key exchange and transcript by two independent implementations.
# Port: 17706.
set -euo pipefail

cd "$(dirname "$0")/.."

port=17706
if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port $port is busy" >&2
  exit 1
fi

work=$(mktemp -d)
server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

go build -o "$work/envelope" ./cmd/envelope

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

start() { # start <key kind> [serve flags...]
  local kind=$1
  shift
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work/certs" "$work/server.keys" "$work/server.out"
  "$work/envelope" ca -dir "$work/certs" -key "$kind" >/dev/null
  "$work/envelope" serve -listen 127.0.0.1:$port -cert "$work/certs/server.pem" -key "$work/certs/server.key" \
    -keylog "$work/server.keys" "$@" >"$work/server.out" 2>/dev/null &
  server_pid=$!
  for _ in $(seq 1 50); do
    lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1 && return
    sleep 0.1
  done
  echo "the server did not start" >&2
  exit 1
}

echo "== curl"
start ecdsa-p256
page=$(curl -sS --cacert "$work/certs/ca.pem" https://localhost:$port/ || true)
case "$page" in *"Hello from Envelope"*"TLS_AES_128_GCM_SHA256"*) ok "curl got the page over TLS 1.3" ;; *) bad "curl got: $page" ;; esac
size=$(curl -sS --cacert "$work/certs/ca.pem" -o /dev/null -w '%{size_download}' "https://localhost:$port/big?n=8000000" || true)
[ "$size" = 8000000 ] && ok "curl downloaded 8 MB, every record decrypted" || bad "curl downloaded $size bytes"
head -c 4000000 /dev/urandom >"$work/upload.bin"
if curl -sS --cacert "$work/certs/ca.pem" --data-binary @"$work/upload.bin" https://localhost:$port/echo | cmp -s - "$work/upload.bin"; then
  ok "curl uploaded 4 MB and got the same bytes back"
else
  bad "the 4 MB echo differs"
fi
if curl -sS https://localhost:$port/ >/dev/null 2>&1; then
  bad "curl trusted a private CA without being told to"
else
  ok "curl refuses the server without the CA"
fi

# One handshake per key kind, cipher suite and group; for each, OpenSSL must
# print the page, and its key log must hold the four secrets the server logged.
client() { # client <kind> <suite> <group> <server suite flag>
  local kind=$1 suite=$2 group=$3 flag=$4
  start "$kind" -suites "$flag"
  : >"$work/client.keys"
  out=$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
    openssl s_client -quiet -connect 127.0.0.1:$port -servername localhost -alpn http/1.1 \
      -CAfile "$work/certs/ca.pem" -verify_return_error -verify_hostname localhost \
      -tls1_3 -ciphersuites "$suite" -groups "$group" -keylogfile "$work/client.keys" 2>&1 || true)
  sleep 0.2
  desc="$kind, $suite, $group"
  case "$group" in X25519) shown=x25519 ;; P-256) shown=secp256r1 ;; *) shown=$group ;; esac
  case "$out" in *"Hello from Envelope"*"$suite"*"$shown"*) ok "$desc: OpenSSL got the page, key exchange $shown" ;; *) bad "$desc: OpenSSL got: $out" ;; esac
  n=0
  missing=0
  while read -r line; do
    n=$((n + 1))
    grep -qxF "$line" "$work/client.keys" || missing=$((missing + 1))
  done <"$work/server.keys"
  if [ "$n" = 4 ] && [ "$missing" = 0 ]; then
    ok "$desc: OpenSSL derived all four secrets the server logged"
  else
    bad "$desc: $missing of $n logged secrets are not in OpenSSL's key log"
  fi
}

echo "== openssl s_client"
client ecdsa-p256 TLS_AES_128_GCM_SHA256 X25519 aes128
client ecdsa-p256 TLS_AES_256_GCM_SHA384 P-256 aes256
client ecdsa-p384 TLS_AES_256_GCM_SHA384 X25519 aes256
client ed25519 TLS_CHACHA20_POLY1305_SHA256 X25519 chacha
client rsa-2048 TLS_AES_128_GCM_SHA256 P-256 aes128
client ecdsa-p256 TLS_AES_256_GCM_SHA384 X25519MLKEM768 aes256
client ed25519 TLS_CHACHA20_POLY1305_SHA256 SecP256r1MLKEM768 chacha

echo "== refusals"
start ecdsa-p256
out=$(printf '' | openssl s_client -connect 127.0.0.1:$port -servername localhost -tls1_2 2>&1 || true)
case "$out" in *"protocol version"*) ok "a TLS 1.2 client gets protocol_version" ;; *) bad "TLS 1.2 client: $out" ;; esac
out=$(printf '' | openssl s_client -connect 127.0.0.1:$port -servername localhost -tls1_3 -alpn h2 2>&1 || true)
case "$out" in *"no application protocol"*) ok "a client that offers only h2 gets no_application_protocol" ;; *) bad "h2 only: $out" ;; esac
sleep 0.3
grep -q "handshake failed" "$work/server.out" && ok "the server logged the failed handshakes" || bad "no failed handshake in the server log"
exit $fail
