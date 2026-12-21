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
| `envelope sniff -listen` by hand | whatever `-listen` says; the notes use `127.0.0.1:17703` | until stopped |

Before a script, check its ports are free:

```
lsof -nP -iTCP:17701 -iTCP:17702 -sTCP:LISTEN
```

`scripts/tap.sh` needs `openssl` and `curl`, builds the binary into a
temporary directory, and stops what it started when it ends, pass or fail.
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
```
