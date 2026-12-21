#!/usr/bin/env bash
# Runs real OpenSSL and curl through `envelope tap` and checks what the tap saw.
# Ports: the tap on 17701, an openssl s_server on 17702, both on loopback.
set -euo pipefail

cd "$(dirname "$0")/.."
TAP=127.0.0.1:17701
SERVER=127.0.0.1:17702

for port in 17701 17702; do
  if lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $port is busy" >&2
    exit 1
  fi
done

work=$(mktemp -d)
cleanup() {
  for port in 17701 17702; do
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

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout "$work/key.pem" -out "$work/cert.pem" -subj /CN=localhost 2>/dev/null

openssl s_server -accept $SERVER -cert "$work/cert.pem" -key "$work/key.pem" -www -quiet \
  >"$work/server.log" 2>&1 &
"$work/envelope" tap -listen $TAP -target $SERVER >"$work/tap.out" 2>/dev/null &
sleep 1

fail=0
check() { # check <description> <pattern>
  if grep -Eq -- "$2" "$work/tap.out"; then
    echo "ok   $1"
  else
    echo "FAIL $1 (no line matching: $2)"
    fail=1
  fi
}

request() { printf 'GET / HTTP/1.0\r\n\r\n'; }

echo "== openssl s_client, TLS 1.3, default key exchange (hybrid)"
request | openssl s_client -connect $TAP -servername localhost -tls1_3 -quiet >/dev/null 2>&1
sleep 0.5
echo "== openssl s_client, TLS 1.3, X25519 only"
request | openssl s_client -connect $TAP -servername localhost -tls1_3 -groups X25519 -quiet >/dev/null 2>&1
sleep 0.5
echo "== openssl s_client, TLS 1.2"
request | openssl s_client -connect $TAP -servername localhost -tls1_2 -quiet >/dev/null 2>&1
sleep 0.5
echo "== curl"
curl -sk --http1.1 -o /dev/null "https://$TAP/"
sleep 0.5
echo "== plain HTTP to the TLS port"
printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 1 127.0.0.1 17701 >/dev/null 2>&1 || true
sleep 0.5

cat "$work/tap.out"
echo
check "client opens with a ClientHello in a 0x0301 record" '\[1\] c→s #1  handshake +0x0301 .*ClientHello\('
check "server answers with a ServerHello"                 '\[1\] s→c #1  handshake +0x0303 .*ServerHello\('
check "TLS 1.3: the rest is application_data"             '\[1\] s→c #3  application_data'
check "hybrid ServerHello is over 1000 bytes"             '\[1\] s→c #1 .*ServerHello\((1[0-9]{3})\)'
check "X25519 ServerHello is under 200 bytes"             '\[2\] s→c #1 .*ServerHello\(([0-9]{1,2}|1[0-9]{2})\)'
check "TLS 1.2: Certificate in the clear"                 '\[3\] s→c #2  handshake .*Certificate\('
check "TLS 1.2: ServerHelloDone"                          'ServerHelloDone\(0\)'
check "curl is relayed too"                               '\[4\] c→s #1  handshake'
check "plain HTTP is named, not mangled"                  'plain HTTP request to a TLS port'
exit $fail
