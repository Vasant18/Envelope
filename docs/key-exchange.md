# The key exchange and the ServerHello

The first flight in each direction settles two things: which parameters both
sides will use, and one shared secret that nobody on the wire can compute.
This part builds the server's half, the ServerHello, and the checks a client
makes on it, and shows the secret appearing on both ends from public
numbers only.

```
go test ./...
go run ./cmd/envelope keyx                       # both ends in one process, A, B and the secret
go run ./cmd/envelope lab x25519                 # the hand-written ladder, with the RFC's example
scripts/keyx.sh                                  # real OpenSSL and curl against the listener
go run ./cmd/envelope keyx -listen 127.0.0.1:17704   # then point any client at it
```

## 1. The exchange, as the chat asked it

The chat asked how two sides end up with the same secret without sending it.
`envelope keyx` runs it:

```
Client -> server: ClientHello
  key_share           x25519, A = 592ba7d3…809a4f      the client's public share
Server -> client: ServerHello
  key_share           x25519, B = 95e2fa0b…030170      the server's public share
Each side now computes the secret
  server, from b and A   defbb13a…671a35
  client, from a and B   defbb13a…671a35
```

`a` and `b` are random private values that never leave their machines. `A`
and `B` are 32 bytes each, in the clear, in the two hello messages. The secret
is `a·B = b·A`: the same point of the curve, reached from either end. An
observer has `A` and `B` and would have to solve the discrete logarithm to get
it (the crypto lab showed why that is out of reach).

This is the only secret derived so far. It is not yet the encryption key:
the key schedule that turns it, plus a hash of the handshake, into traffic
keys comes next, in the key schedule. Until then the client, having read the ServerHello,
can compute its handshake keys and waits for the encrypted rest. The listener
does not send it.

## 2. The ServerHello

The ServerHello of an OpenSSL 4.1 server answering the X25519-only client in
`testdata/records`:

```
16 03 03 00 7a                   record: handshake, 122 bytes
02 00 00 76                      ServerHello, 118 bytes
03 03                            legacy_version: 0x0303
df 0f fa 78 9a e7 ... (32 B)     random
20 ab 71 cf 77 31 ... (32 B)     session id: the client's, echoed back
13 02                            cipher suite: TLS_AES_256_GCM_SHA384
00                               compression: null
00 2e                            extensions: 46 bytes
   00 2b 00 02 03 04               supported_versions: TLS 1.3
   00 33 00 24 00 1d 00 20 ...     key_share: x25519, 32-byte share B
```

Three fields only exist for old software (`legacy_version`, the echoed
session id, the null compression). The decisions are the cipher suite, the
selected version, and the one key share. There is no list of anything: the
server has chosen.

Two values in the random are special.

- **HelloRetryRequest.** A server that cannot use any share the client sent
  answers with a ServerHello whose random is SHA-256 of the text
  `HelloRetryRequest` (`cf21ad74…8a8339c`, checked in the tests), a
  key_share holding just a group, and nothing else. It is how a server says
  "send a share for this group instead".
- **Downgrade marker.** A server that can speak TLS 1.3 but is made to answer
  with TLS 1.2 ends its random with `DOWNGRD\x01` (`\x00` for TLS 1.1 or
  below). A TLS 1.3 client that sees it knows something between the two forced
  the lower version and aborts. The TLS 1.2 capture here, OpenSSL 4.1 server
  answering a client that asked for TLS 1.2 and nothing newer, carries it.

`handshake.ParseServerHello` decodes both forms, strictly, like the ClientHello
parser: every length checked, a repeated extension is `illegal_parameter`, the
key_share is a bare group in a HelloRetryRequest and a full share otherwise.
The captured ServerHellos re-encode to the same bytes, every cut of them is
refused, and the fuzzer asserts that whatever it accepts re-encodes
identically.

## 3. What the server decides

`tls13.Negotiate(clientHello, config)` goes through the ClientHello in order.
Each fault ends the handshake with the alert named:

| Check | Alert |
|---|---|
| no `supported_versions`, or no TLS 1.3 in it | `protocol_version` |
| compression methods are not exactly `[null]` | `illegal_parameter` |
| no cipher suite in common | `handshake_failure` |
| `supported_groups` or `key_share` missing | `missing_extension` |
| a key share for a group not in `supported_groups` | `illegal_parameter` |
| no group in common | `handshake_failure` |
| the client has a group we support but sent no share for it | needs a HelloRetryRequest; this code ends with `handshake_failure` |
| a share of the wrong length, not a point on the curve, or of small order | `illegal_parameter` |

The group is the server's most preferred one for which the client sent a
share. OpenSSL's default ClientHello carries two shares, the hybrid
X25519MLKEM768 and plain x25519; a server that does not do the hybrid takes the
x25519 share from the same message, with no retry. Every captured client
negotiates this way (`TestNegotiateAgainstCapturedClients`), including
OpenSSL's, Go's and Python's.

HelloRetryRequest is the exception. A client run with
`openssl s_client -groups P-256:X25519` sends a share only for its first
choice, P-256. Against a server that does only x25519 the right answer is a
HelloRetryRequest asking for x25519; this code does not send one, so
`scripts/keyx.sh` shows the listener refusing with
`needs a HelloRetryRequest` and OpenSSL receiving `handshake_failure`.

## 4. What the client checks

`Client.ProcessServerHello` is the client's side: the rules RFC 8446 puts on
a ServerHello before the client trusts it.

| A ServerHello that... | Alert |
|---|---|
| has no `supported_versions` and a downgrade marker | `illegal_parameter` |
| has no `supported_versions`, no marker (a plain TLS 1.2 answer) | `protocol_version` |
| selects a version other than TLS 1.3 | `illegal_parameter` |
| has `legacy_version` other than 0x0303 | `illegal_parameter` |
| does not echo the session id, or selects compression | `illegal_parameter` |
| selects a cipher suite the client did not offer | `illegal_parameter` |
| carries an extension the client did not offer | `unsupported_extension` |
| has no `key_share` | `missing_extension` |
| answers for a different group, or with a bad or small-order share | `illegal_parameter` |

A HelloRetryRequest comes back as a `RetryRequiredError`, as on the server's
side, because it is not handled yet.

The downgrade rule is the one worth a second look. TLS 1.2 had no protection
against a network attacker who edited the ClientHello to remove TLS 1.3 and
make both sides settle for 1.2. The marker closes that: the server puts it in
a field the attacker cannot alter without breaking the signature, or the
Finished check, that the TLS 1.2 handshake also has.

## 5. A share of small order

A point of small order, for example all zeros, has a tiny orbit: multiplying
it by any private value lands in one of a handful of results, and for the
clamped scalars X25519 uses, in the neutral element, which is written as 32
zero bytes. A client that sends such a share makes the shared secret zeros
whatever the server's private value is, so the client, or anyone who sees the
exchange, knows the secret. RFC 7748 allows the check and TLS stacks make it;
`crypto/ecdh` returns an error for the result, and `agree` turns it into
`illegal_parameter`. The
tests send all seven known small-order encodings, among them 0, 1, p-1, p and
p+1 (all the same few points in different encodings, because the encoding
accepts values at or above p).

P-256 shares are 65 bytes, `04` then X then Y. They go through
`ecdh.P256().NewPublicKey`, which refuses anything that is not on the curve
and anything in compressed form.

## 6. X25519 by hand

`lab.X25519` is RFC 7748's function, written out: the Montgomery ladder, 255
steps, each a few multiplications mod 2^255-19, using `math/big`.
`envelope lab x25519` runs the RFC's own example, A and B and the shared
secret `4a5d9d5b…1e161742`, then a random pair against `crypto/ecdh`.

It is for reading, and for checking the real thing. `math/big` takes a time
that depends on the numbers, which would leak a private key to anyone who
could time the operation, so connections use `crypto/ecdh`. The test that
ties them together runs a whole client and server exchange and checks that
the secret from `crypto/ecdh` equals the ladder's from the client's private
key and the server's share.

## 7. How it is checked

- **RFC 7748's vectors.** The two scalar-multiplication examples, the iterated
  test (1 and 1000 rounds) and the Alice and Bob exchange. The million-round
  test is left out: with `math/big` it takes minutes.
- **The standard library.** 200 random keys, and 200 random 32-byte points
  (including values at or above p and with the top bit set), give the same
  result as `crypto/ecdh`; clamping and the small-order points behave the same.
- **A real client accepting our ServerHello.** Go's TLS client writes its
  handshake secrets to a key log only after it has accepted a ServerHello and
  derived keys from the server's share. A test runs our server against it for
  its default groups, x25519 only, and P-256 only, and finds the labels in the
  log; a control sends a ServerHello with the wrong session id and finds the
  log empty. OpenSSL 4.1's `-keylogfile` does the same job in
  `scripts/keyx.sh`: it logs `SERVER_HANDSHAKE_TRAFFIC_SECRET` after a ServerHello
  it takes, and nothing after one it refuses. The script runs OpenSSL with its
  default groups, `-groups X25519`, `-groups P-256`, the hybrid alone, TLS 1.2
  only, and a share-less group against an x25519-only server, and curl.
- **Captured clients.** All eight TLS 1.3 ClientHellos from the earlier parts
  negotiate x25519; the TLS 1.2 one is refused with `protocol_version`.
- **Fuzzing.** `FuzzParseServerHello` and `FuzzNegotiate`, seeded with the
  captures; every accepted ServerHello re-encodes identically, and no
  ClientHello makes `Negotiate` panic or return an incoherent result.
- **Faults.** 12 ways of breaking a ClientHello and 16 ways of breaking a
  ServerHello, each checked for the alert it gets.
- **Planted bugs.** 25 deliberate mistakes, one at a time (no clamping, a wrong
  ladder constant, a missing small-order check, a client that skips the session
  id, group or downgrade check, a server that does not echo the session id,
  and so on). All 25 fail the tests; one of them, a client that accepted a
  share labelled with the wrong group, first slipped through and got its own
  test.
