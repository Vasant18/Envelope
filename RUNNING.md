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

No level opens a fixed port yet. Each level that does adds its row here.
