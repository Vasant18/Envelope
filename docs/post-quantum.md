# Post-quantum hybrid key exchange

A key exchange like x25519 or P-256 rests on a problem a large enough quantum
computer would solve: given the public values, find the private one. Nobody has
such a computer. Someone who records encrypted traffic today could still keep it
until somebody does, and read it then. That attack is called harvest now, decrypt
later, and it is why the exchange changes before the computer exists. The signature
on the certificate is another matter: it only has to hold for the length of the
handshake, so it can wait.

ML-KEM (FIPS 203, formerly Kyber) is a key encapsulation method designed to resist
a quantum computer. It is young, so TLS does not replace the curve with it. It
runs both side by side, a **hybrid**: the shared secret is the two secrets joined,
and an attacker has to break both. If ML-KEM turns out to have a flaw, the curve
still protects today's traffic; if the curve falls to a quantum computer, ML-KEM
protects what was recorded.

```
envelope get -v https://www.cloudflare.com/
* TLS 1.3, TLS_AES_128_GCM_SHA256 (0x1301), key exchange X25519MLKEM768 (0x11ec), ...
```

## 1. The two groups

| Group | Code | The share is | The secret is |
|---|---|---|---|
| `X25519MLKEM768` | 0x11ec | ML-KEM key, then the X25519 key | ML-KEM secret, then the X25519 secret |
| `SecP256r1MLKEM768` | 0x11eb | the P-256 key, then the ML-KEM key | the P-256 secret, then the ML-KEM secret |

The order differs between the two, as the specification has it, and is the same in
the client's share, the server's share and the secret. Getting it wrong is silent
until the two ends disagree, which is why Go's and OpenSSL's implementations are
the check (section 4).

ML-KEM is not a Diffie-Hellman exchange: it is encapsulation. The client makes a key
pair and sends the public key (1184 bytes). The server *encapsulates*: it makes a
random secret and a ciphertext (1088 bytes) that only the matching private key can
open, and sends the ciphertext. The client *decapsulates* and gets the same secret.
So the sizes are very different from a curve's:

| | client share | server share | secret |
|---|---|---|---|
| x25519 | 32 bytes | 32 | 32 |
| X25519MLKEM768 | 1216 | 1120 | 64 |
| SecP256r1MLKEM768 | 1249 | 1153 | 64 |

A ClientHello with a hybrid share is about 1.5 KB where x25519 alone gives 300 bytes
(the capture of macOS's curl, which has no hybrid, against OpenSSL's, which does,
showed that: the earlier note on the ClientHello). It still fits one record.

The 64-byte secret goes into the key schedule exactly where a 32-byte one did:
HKDF-Extract takes it as input keying material, whatever its length.

## 2. What the code does

`tls13/kex.go` has the two things a group does, one for each side, behind one
interface for curves and hybrids:

- the client makes a share and a function that, given the server's share, returns
  the secret;
- the server takes the client's share and returns its own share and the secret.

For a hybrid, the client generates an ML-KEM-768 key pair and a curve key, joins
the two public halves; the server cuts the share in two, checks the ML-KEM key is a
valid key (its coefficients must be in range), encapsulates, does the curve
exchange, and joins ciphertext and public key. A share of the wrong length, an
ML-KEM key that is not a key, and a curve key of small order or off the curve are
refused with `illegal_parameter`, and a server share of the wrong length by the
client. `crypto/mlkem` does the ML-KEM arithmetic.

What ML-KEM does with a ciphertext that was changed is the part worth knowing: it
does not report an error. It answers with a *different* key, derived from a secret
inside the private key (implicit rejection), so that a tampered ciphertext teaches
the attacker nothing about whether it was valid. The handshake then fails because the
two ends hold different keys: the client cannot read the server's flight
(`bad_record_mac`), and a test flips a byte of the ciphertext in transit to show it.

### Defaults

- The server prefers `X25519MLKEM768`, then `SecP256r1MLKEM768`, then x25519, then
  P-256.
- The client lists the hybrid and x25519, and sends a key share for **both**. That
  is what browsers, Go and OpenSSL do: a server that has the hybrid gets it, and a
  server that does not gets x25519, with no extra round trip. The cost is a larger
  ClientHello. `ClientConfig.Shares` says how many of the leading groups get a share.
- A client whose first guess is wrong is still answered with a HelloRetryRequest,
  which can ask for a hybrid: the client then sends one hybrid share and nothing else.

## 3. In the wild

Fetched with `envelope get -v`:

| Site | Key exchange |
|---|---|
| example.com (Cloudflare) | X25519MLKEM768 |
| www.cloudflare.com | X25519MLKEM768 |
| www.google.com | X25519MLKEM768 |
| www.wikipedia.org | X25519MLKEM768 |
| github.com | x25519 (no hybrid) |

So most of the traffic of a modern browser to these sites already has this, and the
client written here gets it.

## 4. How it is checked

- **Go's TLS client and server**, for both groups, with the key logs compared: a
  completed handshake and equal handshake and application secrets mean the shares,
  the joining and the order are what Go has. The same for **OpenSSL 4.1**'s
  `s_client` and `s_server`.
- The layout of shares and secrets in each group, checked against halves computed
  on their own with the standard library.
- Our client and server for both groups and every cipher suite, with and without a
  HelloRetryRequest, and equal key logs.
- Shares that are refused: empty, too short, too long, only one half, an ML-KEM key
  out of range, a curve key of small order or off the curve; and server shares of the
  wrong size, refused by the client.
- A byte of the ML-KEM ciphertext changed in transit breaks the handshake.
- A fuzzer on the server's answer to any share, for both groups: a refusal is always
  `illegal_parameter`, and an accepted share gets a share and a secret of the right
  size.
- `scripts/serve.sh` has OpenSSL fetch a page from `envelope serve` with each hybrid
  and compare its key log with the server's.
- Planted bugs: the halves in the wrong order (either group), the share length
  checks removed, the secret joined in the wrong order on either side, the default
  shares and the default preference changed. All fail a test, and the order
  mistakes are caught by Go and OpenSSL and not by our own two ends, which agree
  with each other whichever order they use.

## 5. What this is and is not

This protects the *key exchange* against a future quantum computer, which is the
part harvest-now attacks need. It does not make the handshake quantum-resistant as
a whole: the server's certificate is still signed with ECDSA, RSA or Ed25519, and so
is the CA's. An attacker with a quantum computer could not read recorded sessions,
but could, once the computer exists, forge a certificate, which matters only for
connections made *after* that: nothing recorded in the past is at risk from it. Post-quantum
signatures are the next, separate step, and are not here.
