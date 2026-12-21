# Progress

| # | Level | Status | Note |
|---|---|---|---|
| 0 | Crypto lab | done | [L0](docs/levels/L0-crypto-lab.md) |
| 1 | Record layer | done | [L1](docs/levels/L1-record-layer.md) |
| 2 | `envelope sniff` | next | |
| 3 | Key exchange | | |
| 4 | Key schedule | | |
| 5 | Record protection | | |
| 6 | Server, end to end | | |
| 7 | Client, end to end | | |
| 8 | Attack lab | | |
| 9 | Robustness | | |
| 10 | Post-quantum hybrid | | |
| 11 | Resumption | | |
| 12 | Termination | | |
| 13 | Numbers | | |

Quizzes: L0 and L1 open.

## L0: Crypto lab

Built `lab/`:

- `Group`: finite-field DH, with the p = 23 toy group and the RFC 3526
  2048-bit group; degenerate shares refused; brute-force discrete log.
- `Party`: X25519 key shares through `crypto/ecdh`.
- `UnauthenticatedMITM` and `AuthenticatedMITM`: Mallory reads a card
  number from plain DH; signatures over both shares, in CertificateVerify
  layout, stop her.
- `Seal` / `Open`: AES-128-GCM; `XOR` for the nonce-reuse demo.
- `envelope lab [dh|brute|mitm|aead]` prints the walkthrough with live
  values.

Checked: the chat's worked example (A = 8, B = 19, S = 2); the group 14
constant is a safe prime; 2048-bit and X25519 agreement; every one of 368
flipped bits refused; nonce reuse recovers the second plaintext.

## L1: Record layer

Built `record/`:

- `Reader`: reads records, checks the header (content type, major version,
  length against `Limit`) before reading the body, names plain HTTP on the
  first record, `io.ErrUnexpectedEOF` on a truncated one. Faults come back as
  `*Error` carrying the alert to send.
- `Writer`: splits at `MaxFragment`, one underlying write per record, reuses
  its buffer, writes nothing for an empty payload.
- Alerts: the table of descriptions, `ParseAlert`, `Closure`.
- Handshake messages: `MessageReader` reassembles across and within records,
  caps a message from its header, drops the compatibility change_cipher_spec
  only when allowed, refuses a message that spans a key change;
  `MessageWriter` coalesces and fragments; each `Message` keeps `Raw` for the
  transcript.

Built the tools:

- `envelope tap -target host:port` relays TCP and prints both directions'
  records; `-save` keeps the raw bytes. `envelope records` prints a saved
  stream (`-hex` for Wireshark's hex stream).
- `scripts/tap.sh` runs OpenSSL 4.1 (TLS 1.3 hybrid, TLS 1.3 X25519, TLS 1.2),
  curl and a plain-HTTP client through the tap and checks the output.

Checked:

- six real captures in `testdata/records` (three OpenSSL 4.1 handshakes);
- Go's TLS 1.3 and 1.2 through the tap;
- 200 random flights through random fragment sizes;
- three fuzz targets, seeded with the captures, run 20 to 25 s each with no
  failure;
- 15 planted bugs: 14 caught, the other changes nothing observable;
- findings: with the default hybrid key exchange the ServerHello is exactly
  1088 bytes longer than with X25519, and example.com already answers with it;
  in TLS 1.3 the sizes of the protected records give away which handshake
  message each is.
