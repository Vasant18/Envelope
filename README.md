# Envelope

TLS 1.3 written from RFC 8446 in Go: client, server, record layer and key
schedule by hand. AES-GCM and the curves come from Go's standard library;
ChaCha20-Poly1305, which it lacks, is written here. No third-party modules.

![A full TLS 1.3 handshake, as Envelope runs it](docs/diagrams/handshake.svg)

## Against the RFC

| RFC 8446 | In Envelope |
|---|---|
| §4.1 ClientHello, ServerHello, HelloRetryRequest | yes |
| §4.2.7–8 groups and key shares | X25519, P-256, and the post-quantum hybrid X25519MLKEM768 |
| §4.4 Certificate, CertificateVerify, Finished | ECDSA, Ed25519 and RSA-PSS, chains checked by hand |
| §4.3.2 CertificateRequest | mutual TLS, both sides |
| §4.6.1, §4.2.11 session tickets, PSK resumption | yes, `psk_dhe_ke` only |
| §4.2.10 0-RTT early data | no, by choice: written up, with its replay problem |
| §4.6.3 KeyUpdate | yes |
| §5 record layer, all three suites | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| §7 key schedule | reproduces RFC 8448's trace byte for byte |
| Appendix D, middlebox compatibility | dummy change_cipher_spec, within limits |
| TLS 1.2 and older | no: TLS 1.3 only; a downgrade is detected |

## Checked against real peers

Envelope talks both ways round with Go's `crypto/tls`, OpenSSL and curl, and
Wireshark decrypts its traffic from the key log it writes.

```sh
go run ./cmd/envelope ca -dir certs
go run ./cmd/envelope serve -cert certs/server.pem -key certs/server.key
curl --cacert certs/ca.pem https://localhost:17706/        # a page over Envelope's TLS
go run ./cmd/envelope get -v https://example.com/          # Envelope as the client, post-quantum key exchange
go run ./cmd/envelope attack all                           # fourteen attacks on a live connection
```

The attacks flip bits, replay, reorder, drop and truncate records, strip a cipher
suite from the ClientHello, downgrade to 1.2, present a stolen certificate and
skip handshake messages; each is stopped, with the alert that stops it
([docs/attacks.md](docs/attacks.md)).

## Speed

Same machine, same load ([docs/performance.md](docs/performance.md)):

| | Envelope | crypto/tls |
|---|---|---|
| handshake, ECDSA P-256 + X25519 | 546 µs | 555 µs |
| handshake, with X25519MLKEM768 | 789 µs | 791 µs |
| resumed handshake | 415 µs | 421 µs |
| bulk write, AES-128-GCM | 3380 MB/s | 3385 MB/s |

## Not production

ChaCha20-Poly1305 here is written without secret-dependent branches and checked
against RFC 8439 and OpenSSL, but it is not audited. Envelope is for reading
TLS, not for guarding traffic.

[DESIGN.md](DESIGN.md) · [one note per topic in docs/](docs) · [RUNNING.md](RUNNING.md) · [Diagrams](docs/diagrams) · MIT
