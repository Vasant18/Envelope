#!/usr/bin/env bash
# Runs real OpenSSL and curl against `envelope keyx -listen` and checks the
# answers. OpenSSL writes its handshake secrets to a key log only after it has
# accepted a ServerHello and derived keys from the server's key share, so a
# line in that log means the ServerHello was one a real client takes.
# Ports: 17704 (a server for x25519 and P-256), 17705 (x25519 only).
set -euo pipefail

cd "$(dirname "$0")/.."

for port in 17704 17705; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $port is busy" >&2
    exit 1
  fi
done

work=$(mktemp -d)
cleanup() {
  for port in 17704 17705; do
    pid=$(lsof -ti :$port -sTCP:LISTEN 2>/dev/null || true)
    if [ -n "$pid" ]; then
      kill $pid 2>/dev/null || true
      wait $pid 2>/dev/null || true
    fi
  done
  rm -rf "$work"
}
trap cleanup EXIT

go build -o "$work/envelope" ./cmd/envelope
"$work/envelope" keyx -listen 127.0.0.1:17704 -groups x25519,p256 -keylog "$work/ours.log" >"$work/both.out" 2>/dev/null &
"$work/envelope" keyx -listen 127.0.0.1:17705 -groups x25519 >"$work/x25519.out" 2>/dev/null &
sleep 1

fail=0
check() { # check <description> <file> <pattern>
  if grep -Eq -- "$3" "$2"; then
    echo "ok   $1"
  else
    echo "FAIL $1 (no line matching: $3 in $(basename "$2"))"
    fail=1
  fi
}
absent() { # absent <description> <file> <pattern>
  if grep -Eq -- "$3" "$2"; then
    echo "FAIL $1 (found: $3 in $(basename "$2"))"
    fail=1
  else
    echo "ok   $1"
  fi
}

client() { # client <port> <keylog> [s_client args...]
  local port=$1 log=$2
  shift 2
  : >"$log"
  printf '' | openssl s_client -connect 127.0.0.1:$port -servername localhost -keylogfile "$log" "$@" \
    >"$log.out" 2>&1 || true
  sleep 0.4
}

echo "== openssl s_client, default groups (hybrid and x25519)"
client 17704 "$work/k1" -tls1_3
echo "== openssl s_client, -groups X25519"
client 17704 "$work/k2" -tls1_3 -groups X25519
echo "== openssl s_client, -groups P-256"
client 17704 "$work/k3" -tls1_3 -groups P-256
echo "== openssl s_client, -groups X25519MLKEM768 only"
client 17704 "$work/k4" -tls1_3 -groups X25519MLKEM768
echo "== openssl s_client, -tls1_2"
client 17704 "$work/k5" -tls1_2
echo "== openssl s_client, -groups P-256:X25519 against the x25519-only server"
client 17705 "$work/k6" -tls1_3 -groups P-256:X25519
# The same handshake with each of the three suites. OpenSSL derives its
# handshake secrets from its own copy of the shared secret and the hellos,
# so a line of its key log that appears in ours, to the last digit, means
# the whole chain, key exchange to transcript to schedule, agrees.
for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
  echo "== openssl s_client, -ciphersuites $suite"
  client 17704 "$work/ks-$suite" -tls1_3 -ciphersuites $suite
done
echo "== curl"
curl -sk --http1.1 -m 3 -o /dev/null "https://127.0.0.1:17704/" || true
sleep 0.6

cat "$work/both.out" "$work/x25519.out"
echo

check  "default: the server took the x25519 share"      "$work/both.out" 'server chose +x25519'
check  "default: OpenSSL derived handshake keys"        "$work/k1" '^SERVER_HANDSHAKE_TRAFFIC_SECRET '
check  "X25519: OpenSSL derived handshake keys"         "$work/k2" '^SERVER_HANDSHAKE_TRAFFIC_SECRET '
check  "P-256: the server chose secp256r1"              "$work/both.out" 'server chose +secp256r1'
check  "P-256: OpenSSL derived handshake keys"          "$work/k3" '^SERVER_HANDSHAKE_TRAFFIC_SECRET '
check  "hybrid only: refused with handshake_failure"    "$work/both.out" 'client key shares X25519MLKEM768 \(0x11ec\), 1216-byte share$'
check  "hybrid only: OpenSSL saw the alert"             "$work/k4.out" 'alert handshake failure'
absent "hybrid only: no keys derived"                   "$work/k4" 'HANDSHAKE_TRAFFIC_SECRET'
check  "TLS 1.2 client: protocol_version"               "$work/both.out" 'sent a fatal protocol_version alert'
check  "TLS 1.2 client: OpenSSL saw the alert"          "$work/k5.out" 'alert protocol version'
check  "no share for the group the server wants: a HelloRetryRequest" "$work/x25519.out" 'sent a HelloRetryRequest for x25519'
check  "...and OpenSSL answered it, deriving keys"      "$work/k6" '^SERVER_HANDSHAKE_TRAFFIC_SECRET '
for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
  line=$(grep '^SERVER_HANDSHAKE_TRAFFIC_SECRET ' "$work/ks-$suite" || true)
  if [ -n "$line" ] && grep -qxF "$line" "$work/ours.log"; then
    echo "ok   $suite: OpenSSL's server handshake secret is the one we derived"
  else
    echo "FAIL $suite: OpenSSL's server handshake secret is not in our key log"
    fail=1
  fi
  check  "$suite: the server chose it" "$work/both.out" "TLS_${suite#TLS_} \(0x13"
done
check  "curl was answered too"                          "$work/both.out" 'connection [0-9]+ .*'
exit $fail
