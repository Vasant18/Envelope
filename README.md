# Envelope

TLS 1.3 written from the RFC in Go, one part at a time, to learn what
every byte of a handshake does. The protocol is hand-written; AES-GCM and the
curves come from Go's standard library, and ChaCha20-Poly1305, which the
standard library lacks, is written here. No third-party modules.

- [DESIGN.md](DESIGN.md): scope, what is hand-written, how it is checked, the parts
- [PROGRESS.md](PROGRESS.md): where each part stands
- [RUNNING.md](RUNNING.md): commands and ports
- [docs/](docs/): one note per part

```
go test ./...
go run ./cmd/envelope lab          # Diffie-Hellman, man-in-the-middle, AES-GCM
scripts/tap.sh                     # print the TLS records of real OpenSSL and curl
go run ./cmd/envelope sniff -listen 127.0.0.1:17703   # decode any client's ClientHello
go run ./cmd/envelope keyx                            # a key exchange, both ends shown
scripts/keyx.sh                                       # real OpenSSL and curl against our ServerHello
go run ./cmd/envelope schedule                        # RFC 8448's key schedule, every value checked
go run ./cmd/envelope ca -dir certs                   # a test CA and a server certificate
go run ./cmd/envelope serve -cert certs/server.pem -key certs/server.key
curl --cacert certs/ca.pem https://localhost:17706/   # a page from our own TLS server
scripts/serve.sh                                      # curl and OpenSSL against it, key logs compared
go run ./cmd/envelope get -v https://example.com/     # our own TLS client, chain checked by hand, post-quantum key exchange
scripts/get.sh                                        # the client against our server and OpenSSL's
go run ./cmd/envelope resume https://www.cloudflare.com/   # session tickets: what a resumed handshake saves
scripts/resume.sh                                     # resumption with our server, OpenSSL's, and real sites if asked
go run ./cmd/envelope proxy -h                        # TLS terminated in front of a plain-HTTP backend
scripts/proxy.sh                                      # a tap sees ciphertext; the proxy and the backend see the request
go test ./tls13 -run xxx -bench . -cpu 1              # handshakes and bulk data against crypto/tls
scripts/bench.sh                                      # our server, crypto/tls and OpenSSL under the same load
go run ./cmd/envelope attack all                      # fourteen attacks on a live connection, and what stops each
scripts/fuzz.sh                                       # every fuzz target in the module
go run ./cmd/envelope decrypt -keylog testdata/decrypt/openssl41-aes128-gcm.keys \
    testdata/decrypt/openssl41-aes128-gcm-client.bin testdata/decrypt/openssl41-aes128-gcm-server.bin
```

MIT licensed, see [LICENSE](LICENSE).
