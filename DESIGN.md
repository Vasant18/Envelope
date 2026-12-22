# Envelope: TLS 1.3 from scratch, in Go

HTTP is the letter. TLS is the envelope: it proves who the letter is from
and lets nobody else read or change it. Envelope builds that envelope by
hand, a TLS 1.3 client and server written from the RFC, to learn exactly
what every byte of a handshake does.

The pitch is one test: `curl --cacert ca.pem https://localhost:17706/`
gets a page back from a server whose every TLS byte, from the first
ClientHello parse to the last encrypted record, is Envelope's code. Then
the same works the other way: Envelope's client fetches a page from
google.com and checks its certificate chain itself.

## What is built by hand, and what is not

| Built by hand | Taken from the Go standard library |
|---|---|
| Record framing, reading and writing TLS records | AES, GCM |
| Every handshake message: encode and decode | X25519, P-256, ECDSA, Ed25519, RSA-PSS |
| The handshake state machine, client and server | SHA-256, SHA-384, HMAC |
| The transcript hash and the whole key schedule | ML-KEM-768 (for the hybrid key exchange) |
| Record protection: nonces, inner content type, padding | X.509 *creation* of test certificates |
| Certificate-chain checks: names, dates, usage, signatures | |
| HKDF (checked against `crypto/hkdf`) | |
| ChaCha20-Poly1305 (the standard library has none) | |
| Alerts, HelloRetryRequest, KeyUpdate, tickets | |

The protocol is ours. The raw maths is the standard library's, because
hand-written ciphers leak through timing. The one exception is
ChaCha20-Poly1305, which the standard library does not offer and TLS 1.3 needs:
it is written here without secret-dependent branches or lookups, checked
against RFC 8439 and OpenSSL, and not audited. A few primitives are also written
by hand in learning-only code (toy Diffie-Hellman, HKDF, X25519), tested
against the standard library, and never used on the real path.

No third-party modules. `go.mod` stays empty of requirements.

## Scope

In:

- TLS 1.3 (RFC 8446), client and server.
- Cipher suite `TLS_AES_128_GCM_SHA256` (the one every TLS 1.3 stack must
  have); `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` later,
  once the key schedule is generic over the hash.
- Key exchange X25519, then P-256, then the hybrid X25519MLKEM768.
- Server signatures with ECDSA, Ed25519 and RSA-PSS keys; verification of
  the same (real sites use all three).
- Mutual TLS (client certificates).
- Session tickets and PSK resumption, without 0-RTT data.

Out, theory only (written up in the notes, not coded):

- TLS 1.2 and older: RSA key transport, why it was removed, CBC padding
  oracles.
- 0-RTT early data and its replay problem.
- QUIC and HTTP/3, where TLS runs inside a UDP transport.
- Encrypted Client Hello.

## Layout

```
Envelope/
  lab/          toy DH, unauthenticated DH and its MITM, AEAD, signatures, X25519 by hand
  record/       record framing, handshake-message reassembly, record protection
  aead/         the cipher of a suite, from a traffic key
  chacha20poly1305/  RFC 8439, by hand
  handshake/    handshake messages and extensions, fingerprints
  keysched/     HKDF, HKDF-Expand-Label, Derive-Secret, transcript, key log
  certs/        test CA and certificates, PEM files, chain checks by hand, system roots
  tls13/        negotiation, key exchange, client and server state machines
  attack/       a relay that tampers with a live connection, and the attack scenarios
  cmd/envelope  the CLI: lab, sniff, serve, get, attack, proxy, bench
  scripts/      end-to-end runs against OpenSSL and curl
  internal/     rfc8448: the RFC's handshake as test data
  testdata/     RFC 5869 vectors, captured handshakes, fuzz corpora
  docs/         one note per part: the idea and the bytes
```

## How we know it is right

Agreement with itself proves nothing, so every part is checked against
something outside Envelope:

1. **RFC 8448** prints a complete TLS 1.3 handshake with every secret and
   key. The key schedule must reproduce it byte for byte.
2. **Go's `crypto/tls`** runs in the same test process: Envelope's client
   against its server and the other way round.
3. **OpenSSL 4.1** (`openssl s_server`, `s_client`) and **curl** must
   complete handshakes with Envelope and exchange data.
4. **Wireshark** decrypts Envelope's traffic with the `SSLKEYLOGFILE` that
   Envelope writes. If the key schedule is off by one byte, it cannot.
5. **Fuzzing** (`go test -fuzz`) on every parser, seeded with real captured
   ClientHellos.

## Parts

| Part | What it shows |
|---|---|
| Crypto lab | DH with p = 23, then with 2048 bits; a MITM on unauthenticated DH and a signature stopping it; AES-GCM tamper and nonce-reuse failures |
| Record layer | The 5-byte header, content types, the 2^14 limit, handshake-message reassembly; `envelope tap` prints the records of real OpenSSL and curl connections |
| `envelope sniff` | Decode real ClientHellos (SNI, versions, groups, key shares, signature algorithms) from curl, OpenSSL, Go and a browser; a JA4 fingerprint |
| Key exchange | X25519 and P-256 key shares, the ServerHello and the client's checks on it, HelloRetryRequest and downgrade markers parsed; a hand-written X25519 checked against `crypto/ecdh` |
| Key schedule | Hand-written HKDF, the transcript hash, every RFC 8448 secret, `SSLKEYLOGFILE`; all three TLS 1.3 suites, checked against Go's and OpenSSL's key logs |
| Record protection | Per-record nonces, the inner content type, padding, key-update limits; hand-written ChaCha20-Poly1305; `envelope decrypt` reads captured OpenSSL and Go conversations back with a key log |
| Server, end to end | Test CA and leaf, EncryptedExtensions, Certificate, CertificateVerify, Finished, application data; curl, OpenSSL and Go's client get pages; RFC 8448's server flight reproduced byte for byte |
| Client, end to end | `envelope get` connects to real sites; the chain is checked by hand against the system roots and agrees with `x509.Verify` on thousands of random chains; mutual TLS both ways; RFC 8448's client records reproduced byte for byte |
| Attack lab | Tampered, replayed, reordered, dropped and truncated records; skipped handshake messages (the state-machine mistakes behind real CVEs); downgrade markers; forward secrecy and what a stolen key still gives; a rogue root; every parser fuzzed |
| Robustness | HelloRetryRequest from both sides with RFC 8448's retry reproduced; KeyUpdate in both directions across the three suites, Go and OpenSSL; handshake timeouts, reads that survive a deadline, alerts that end the connection |
| Post-quantum hybrid | X25519MLKEM768 and SecP256r1MLKEM768 with `crypto/mlkem`; Go, OpenSSL 4.1 and real sites (Cloudflare, Google, Wikipedia) interoperate; harvest-now-decrypt-later explained |
| Resumption | NewSessionTicket, PSK binders, measured handshake savings; RFC 8448's resumed handshake reproduced, Go, OpenSSL and real sites resume with it |
| Termination | Envelope in front of a plain-HTTP backend: decrypt, show the plaintext a WAF sees, add X-Forwarded-For and drop the ones a client writes, forward in clear or re-encrypt (bridging) |
| Numbers | Handshakes per second against throughput; pprof of where the CPU goes; buffer reuse and escape analysis; against `crypto/tls` and `openssl s_server`; the record layer brought level with `crypto/tls` |

Each part: a short note, the code, tests against the outside checks above,
and an entry in `PROGRESS.md` with what was built.

## Conventions

- Ports: `17700` to `17799`, listed in `RUNNING.md`. Tests use random
  loopback ports.
- Code comments are short and only say why. The teaching lives in
  `docs/`.
- Notes, comments and commit messages name the thing, never a number: "the key
  schedule", not an index into the list of parts.
- Commits are authored and signed as Vasant18. Pushes go to
  `github.com/Vasant18/Envelope` as the Vasant18 account.
- Constant-time comparisons for every MAC and Finished check
  (`crypto/subtle`, `hmac.Equal`).
- Secrets never go to logs, except to an `SSLKEYLOGFILE` the user asked for.
