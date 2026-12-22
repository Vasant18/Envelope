#!/usr/bin/env bash
# Envelope's server against crypto/tls and OpenSSL's s_server, with the same load
# and the same certificate: new handshakes per second (four s_time clients at once)
# and bulk download speed (envelope get, four connections). Ports: 17706 (envelope
# serve), 17707 (openssl s_server), 17711 (crypto/tls).
# Usage: scripts/bench.sh [seconds of handshakes per server, default 5]
set -euo pipefail

cd "$(dirname "$0")/.."
secs=${1:-5}

for port in 17706 17707 17711; do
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
go build -o "$work/gotlsserver" ./internal/gotlsserver
"$work/envelope" ca -dir "$work/certs" >/dev/null
cert=$work/certs/server.pem key=$work/certs/server.key ca=$work/certs/ca.pem
size=250000000
head -c $size /dev/zero >"$work/big.bin"

wait_for() { for _ in $(seq 1 50); do lsof -nP -iTCP:$1 -sTCP:LISTEN >/dev/null 2>&1 && return; sleep 0.1; done; echo "nothing listens on $1" >&2; exit 1; }

"$work/envelope" serve -cert "$cert" -key "$key" -listen 127.0.0.1:17706 >/dev/null 2>&1 &
pids+=($!)
(cd "$work" && exec openssl s_server -accept 127.0.0.1:17707 -cert "$cert" -key "$key" -tls1_3 -WWW -quiet >/dev/null 2>&1) &
pids+=($!)
"$work/gotlsserver" -listen 127.0.0.1:17711 -cert "$cert" -key "$key" >/dev/null 2>&1 &
pids+=($!)
wait_for 17706; wait_for 17707; wait_for 17711

handshakes() { # port -> new connections per second, four clients at once
  local out=$work/st.$1
  for i in 1 2 3 4; do
    openssl s_time -connect 127.0.0.1:$1 -new -time "$secs" -tls1_3 >"$out.$i" 2>&1 &
  done
  wait $(jobs -p | grep -v -F -f <(printf '%s\n' "${pids[@]}") ) 2>/dev/null || true
  cat "$out".* | awk -v s="$secs" '/connections in/ { n += $1 } END { printf "%.0f", n / s }'
}

download() { # url -> MB/s, four connections at once
  python3 - "$work/envelope" "$ca" "$1" "$size" <<'PY'
import subprocess, sys, time
exe, ca, url, size = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
t = time.time()
procs = [subprocess.Popen([exe, "get", "-roots", ca, "-o", "/dev/null", url]) for _ in range(4)]
for p in procs:
    if p.wait() != 0:
        sys.exit("a download failed")
print(f"{4 * size / (time.time() - t) / 1e6:.0f}")
PY
}

echo "new TLS 1.3 handshakes per second (ECDSA P-256 certificate, four s_time clients, ${secs}s each)"
printf '  %-22s %8s\n' "envelope serve" "$(handshakes 17706)"
printf '  %-22s %8s\n' "crypto/tls (Go)" "$(handshakes 17711)"
printf '  %-22s %8s   (one connection at a time)\n' "openssl s_server" "$(handshakes 17707)"
echo
echo "four connections each downloading $((size / 1000000)) MB, MB per second in all (envelope get is the client for all three)"
printf '  %-22s %8s\n' "envelope serve" "$(download "https://localhost:17706/big?n=$size")"
printf '  %-22s %8s\n' "crypto/tls (Go)" "$(download "https://localhost:17711/big?n=$size")"
printf '  %-22s %8s\n' "openssl s_server" "$(download "https://localhost:17707/big.bin")"
