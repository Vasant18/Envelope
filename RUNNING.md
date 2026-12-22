# Running Envelope

Go 1.27, standard library only. Tests run offline; fetching real sites is
opt-in: `ENVELOPE_NETWORK=1 go test ./cmd/envelope -run GetRealSites` or
`ENVELOPE_NETWORK=1 scripts/get.sh`.

```
go test ./...
go test -race ./...
go run ./cmd/envelope lab
```

## Ports

Envelope uses `127.0.0.1:17700` to `17799`. Tests use random loopback
ports.

| What | Port | Lives |
|---|---|---|
| `go test ./...` | random loopback ports | for each test only |
| `scripts/tap.sh` | `127.0.0.1:17701` (the tap), `127.0.0.1:17702` (an `openssl s_server`) | until the script ends |
| `envelope tap` by hand | `127.0.0.1:17701` unless `-listen` says otherwise | until stopped |
| `scripts/keyx.sh` | `127.0.0.1:17704` (x25519 and P-256), `127.0.0.1:17705` (x25519 only) | until the script ends |
| `scripts/serve.sh` | `127.0.0.1:17706` | until the script ends |
| `scripts/get.sh` | `127.0.0.1:17706` (envelope serve), `127.0.0.1:17707` (openssl s_server) | until the script ends |
| `scripts/bench.sh` | `127.0.0.1:17706` (envelope serve), `127.0.0.1:17707` (openssl s_server), `127.0.0.1:17711` (crypto/tls) | until the script ends |
| `scripts/proxy.sh` | `127.0.0.1:17708` (proxy), `127.0.0.1:17709` (backend), `127.0.0.1:17710` (tap) | until the script ends |
| `scripts/resume.sh` | `127.0.0.1:17706` (envelope serve), `127.0.0.1:17707` (openssl s_server) | until the script ends |
| `envelope get` | none | runs and exits |
| `envelope attack` | none (in-memory connections) | runs and exits |
| `scripts/fuzz.sh` | none | until it ends |
| `envelope serve` by hand | `127.0.0.1:17706` unless `-listen` says otherwise | until stopped |
| `envelope keyx -listen` by hand | whatever `-listen` says; the notes use `127.0.0.1:17704` | until stopped |
| `envelope schedule` | none | runs and exits |
| `envelope decrypt` | none | runs and exits |
| `envelope sniff -listen` by hand | whatever `-listen` says; the notes use `127.0.0.1:17703` | until stopped |

Before a script, check its ports are free:

```
lsof -nP -iTCP:17701 -iTCP:17702 -iTCP:17704 -iTCP:17705 -iTCP:17706 -iTCP:17707 -iTCP:17708 -iTCP:17709 -iTCP:17710 -iTCP:17711 -sTCP:LISTEN
```

`scripts/tap.sh`, `scripts/keyx.sh`, `scripts/serve.sh`, `scripts/get.sh`, `scripts/resume.sh`, `scripts/proxy.sh` and `scripts/bench.sh` need `openssl` and `curl`, build the
binary into a temporary directory, and stop what they started when they end, pass or fail.
If it is killed, stop the leftovers by port, not by name:
`kill $(lsof -ti :17702 -sTCP:LISTEN)`.

The tap also reaches the real internet if you point it there:

```
go run ./cmd/envelope tap -target example.com:443
openssl s_client -connect 127.0.0.1:17701 -servername example.com
```

## Tests

```
go test ./...
go test -race ./...
go test ./record -run '^$' -fuzz FuzzReader -fuzztime 30s
go test ./handshake -run '^$' -fuzz FuzzParseClientHello -fuzztime 30s
go test ./handshake -run '^$' -fuzz FuzzParseServerHello -fuzztime 30s
scripts/fuzz.sh 30      # every target below, found from the source
go test ./tls13 -run '^$' -fuzz FuzzNegotiate -fuzztime 30s
go test ./tls13 -run '^$' -fuzz FuzzClientHandshakeAgainstAnyServer -fuzztime 30s
go test ./handshake -run '^$' -fuzz FuzzParseCertificateRequest -fuzztime 30s
go test ./tls13 -run '^$' -fuzz FuzzServerHandshakeAfterTheHello -fuzztime 30s
go test ./handshake -run '^$' -fuzz FuzzServerFlightParsers -fuzztime 30s
go test ./keysched -run '^$' -fuzz FuzzExpandLabel -fuzztime 30s
go test ./keysched -run '^$' -fuzz FuzzExpandAgainstStdlib -fuzztime 30s
go test ./record -run '^$' -fuzz FuzzOpen -fuzztime 30s
go test ./chacha20poly1305 -run '^$' -fuzz FuzzPoly1305 -fuzztime 30s
```

A server of your own, with a certificate from `envelope ca`:

```
go run ./cmd/envelope ca -dir /tmp/certs
go run ./cmd/envelope serve -cert /tmp/certs/server.pem -key /tmp/certs/server.key -keylog /tmp/certs/keys.log
curl --cacert /tmp/certs/ca.pem https://localhost:17706/
```
