# Envelope

TLS 1.3 written from the RFC in Go, one level at a time, to learn what
every byte of a handshake does. The protocol is hand-written; the ciphers
and curves come from Go's standard library. No third-party modules.

- [DESIGN.md](DESIGN.md): scope, what is hand-written, how it is checked, the levels
- [PROGRESS.md](PROGRESS.md): where each level stands
- [RUNNING.md](RUNNING.md): commands and ports
- [docs/levels/](docs/levels/): one note per level, with a quiz

```
go test ./...
go run ./cmd/envelope lab          # Diffie-Hellman, man-in-the-middle, AES-GCM
scripts/tap.sh                     # print the TLS records of real OpenSSL and curl
```

MIT licensed, see [LICENSE](LICENSE).
