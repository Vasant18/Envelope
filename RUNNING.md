# Running Envelope

Go 1.27, offline, standard library only.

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
| `envelope serve` by hand | `127.0.0.1:17706` unless `-listen` says otherwise | until stopped |
| `envelope keyx -listen` by hand | whatever `-listen` says; the notes use `127.0.0.1:17704` | until stopped |
| `envelope schedule` | none | runs and exits |
| `envelope decrypt` | none | runs and exits |
| `envelope sniff -listen` by hand | whatever `-listen` says; the notes use `127.0.0.1:17703` | until stopped |

Before a script, check its ports are free:

```
lsof -nP -iTCP:17701 -iTCP:17702 -iTCP:17704 -iTCP:17705 -iTCP:17706 -sTCP:LISTEN
```

`scripts/tap.sh`, `scripts/keyx.sh` and `scripts/serve.sh` need `openssl` and `curl`, build the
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
go test ./tls13 -run '^$' -fuzz FuzzNegotiate -fuzztime 30s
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
