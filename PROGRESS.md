# Progress

| # | Level | Status | Note |
|---|---|---|---|
| 0 | Crypto lab | done | [L0](docs/levels/L0-crypto-lab.md) |
| 1 | Record layer | next | |
| 2 | `envelope sniff` | | |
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

Quizzes: L0 open.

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
