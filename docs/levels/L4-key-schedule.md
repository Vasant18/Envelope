# L4: The key schedule

The key exchange gave both sides one shared secret. A connection needs many
keys: one for each direction, one set for the handshake and another for
the application data, a key for each Finished message, and later a secret that
session tickets come from. They must differ from each other, they must be tied
to everything that was said so far, and learning one must not reveal the
others. The key schedule is the chain of HKDF steps that makes them.

```
go test ./...
go run ./cmd/envelope schedule                    # RFC 8448's handshake, 19 secrets, each checked
go run ./cmd/envelope keyx                        # the exchange, then the handshake secrets, both sides
scripts/keyx.sh                                   # OpenSSL's handshake secrets against ours, three suites
go run ./cmd/envelope keyx -listen 127.0.0.1:17704 -keylog keys.log
```

## 1. HKDF: two operations

HKDF (RFC 5869) is two steps built on HMAC, written out in `keysched/hkdf.go`.

- **Extract** (`HMAC(salt, input)`) takes input that may be uneven, such as an
  x25519 shared secret with its structure, and turns it into a uniformly
  random key of one hash length. The salt is the HMAC key.
- **Expand** stretches a key into as many bytes as needed: block 1 is
  `HMAC(key, info || 0x01)`, block 2 is `HMAC(key, block1 || info || 0x02)`, and
  so on, up to 255 blocks. The `info` string says what the output is for.

An empty salt means a string of zeros as long as the hash. HMAC pads its key
with zeros anyway, so an empty salt and a zero salt of any length up to the
hash's block size give the same result, and the code relies on neither being special.

It is checked against the seven test cases of RFC 5869 (SHA-256 and SHA-1,
including no salt and no info), against `crypto/hkdf` on random inputs with
SHA-256 and SHA-384, at every boundary length up to the 255-block limit, and by
two fuzzers.

## 2. HKDF-Expand-Label: a name for every secret

TLS never calls Expand with a bare string. `ExpandLabel(secret, label, context,
length)` builds the info as:

```
00 20                        the output length, 32
0d 74 6c 73 31 33 20 ...     the label, "tls13 " + "derived", with a 1-byte length
20 e3 b0 c4 42 ...           the context, here the hash of nothing, with a 1-byte length
```

(That is the info of the first step in RFC 8448, byte for byte, and the code
reproduces it.) The `tls13 ` prefix keeps these secrets apart from anything
another protocol derives from the same key, and the label keeps the client's
handshake secret apart from the server's: the same key with a different label
is an unrelated output (`TestDifferentLabelsGiveDifferentSecrets`).
`DeriveSecret` is `ExpandLabel` with a transcript hash as the context.

## 3. The chain

```
 PSK, or 32 zeros ──Extract──▶ Early Secret
                                  │ Derive-Secret(., "derived", "")
 shared secret (x25519) ─Extract(salt = derived)─▶ Handshake Secret
                                  │
                                  ├─ "c hs traffic"  ─▶ client handshake traffic secret ┐ transcript:
                                  ├─ "s hs traffic"  ─▶ server handshake traffic secret ┘ ClientHello..ServerHello
                                  │ Derive-Secret(., "derived", "")
 32 zeros ──────────────Extract(salt = derived)──▶ Master Secret
                                  │
                                  ├─ "c ap traffic" ─▶ client application traffic secret 0 ┐ transcript:
                                  ├─ "s ap traffic" ─▶ server application traffic secret 0 ┤ ClientHello..server Finished
                                  ├─ "exp master"   ─▶ exporter master secret             ┘
                                  └─ "res master"   ─▶ resumption master secret   (through client Finished)
```

Each stage mixes in the previous one through a "derived" step first, so a
secret from a later stage cannot be run backwards to an earlier one. The
handshake stage is the only one that takes new input, the key exchange's
shared secret. The master stage takes zeros: nothing new to add, and the
transcript alone separates its outputs. `keysched.Schedule` only moves forward,
and refuses (`errOrder`) a call made from the wrong stage.

## 4. The transcript

The handshake traffic secrets are bound to the hash of the ClientHello and
ServerHello, as sent, each with its 4-byte message header. The application
secrets are bound to everything up to the server's Finished. Anyone who
alters a message in between, a downgraded cipher list or a swapped key
share, gets different keys from the honest side, and the Finished messages
(a MAC under a key from the handshake secret, over the transcript) then fail.

`TestAChangedHelloChangesEverySecret` flips each one of the 196 bytes of the
ClientHello and the 90 of the ServerHello in turn, and checks that both
handshake traffic secrets change every time.

`Transcript.Sum` returns the hash so far without ending it, because the next
message is still to come. That is `hash.Hash`'s own behaviour; a planted bug
that reset it was caught.

## 5. Keys, Finished and the rest

- **Traffic keys.** From any traffic secret: `key = ExpandLabel(secret, "key",
  "", keyLen)` and `iv = ExpandLabel(secret, "iv", "", 12)`. The key is 16
  bytes for AES-128-GCM and 32 for AES-256-GCM and ChaCha20-Poly1305. The
  record protection level uses them.
- **Finished.** `finished_key = ExpandLabel(base, "finished", "", hashLen)`
  and the message holds `HMAC(finished_key, transcript hash)`: proof that the
  sender has the handshake secret and has seen the same handshake.
- **KeyUpdate.** The next traffic secret is `ExpandLabel(secret, "traffic upd")`.
- **Resumption.** One ticket's pre-shared key is `ExpandLabel(resumption
  master, "resumption", ticket nonce)`.

The schedule is generic over the hash. TLS_AES_128_GCM_SHA256 and
TLS_CHACHA20_POLY1305_SHA256 run it on SHA-256 (32-byte secrets);
TLS_AES_256_GCM_SHA384 runs it on SHA-384 (48-byte secrets), and everything
above, the "derived" hash of nothing included, follows the suite. The server
now offers all three.

## 6. The key log

`keysched.KeyLog` writes the secrets in the NSS key log format that browsers,
OpenSSL, Go and Wireshark share:

```
SERVER_HANDSHAKE_TRAFFIC_SECRET <client random, 64 hex digits> <secret, hex>
```

One line per secret, named by the label and by the ClientHello's random so a
capture can be matched to its keys. Point Wireshark at the file (Preferences,
Protocols, TLS, "(Pre)-Master-Secret log filename") and it decrypts what the
keys cover. `envelope keyx -listen ... -keylog file` (or `$SSLKEYLOGFILE`)
writes the handshake secrets this way; the file is created readable by its
owner only, and whoever reads it can read the traffic. A `nil` key log writes
nothing, so the handshake code logs unconditionally.

## 7. The RFC's own handshake

RFC 8448, section 3, prints a whole handshake: the keys, every message, every
intermediate value. `internal/rfc8448` holds it, copied from the RFC's text by
`extract.py`, and `envelope schedule` runs it through the code:

```
4. Handshake secret = HKDF-Extract(salt derived, IKM the x25519 shared secret)
    1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac  ✓
5. client_handshake_traffic_secret = Derive-Secret(handshake, "c hs traffic", transcript)
    b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21  ✓
```

Nineteen values (the early, handshake and master secrets, the "derived" salts,
the transcript hashes, both sides' handshake and application traffic secrets,
the server's keys and IVs, both Finished MACs, the resumption master secret)
all equal the RFC's. The tests check more: the
HKDF info bytes the RFC prints, the transcript hashes at each point, the
exporter secret, the resumption key, and that the RFC's own ClientHello and
ServerHello parse, re-encode to the same bytes, and negotiate in the code of the
earlier levels. The shared secret there comes out of both `crypto/ecdh` and
the hand-written ladder from the RFC's two private keys.

## 8. Against real implementations

RFC 8448 only has SHA-256. The other suites, and the whole chain from key
exchange through transcript to schedule, are checked against two real stacks:

- **Go's TLS client** writes its handshake secrets to a key log after it takes a
  ServerHello. Against our server, for x25519, P-256, AES-256-GCM with SHA-384
  and ChaCha20-Poly1305, the lines in Go's log equal the ones our server
  derived and logged, to the last digit.
- **OpenSSL 4.1's `s_client -keylogfile`** logs its `SERVER_HANDSHAKE_TRAFFIC_SECRET`
  right after the ServerHello. `scripts/keyx.sh` runs it once per suite and
  requires its line to appear, identical, in our key log.

Two stacks written independently deriving the same secrets from the same bytes
is the check that the byte strings, the labels, the hash choice and the
ordering all agree, not only this code's reading of the RFC.

## 9. How it is checked

- RFC 5869's seven vectors; the standard library on random and boundary inputs.
- RFC 8448's handshake, 19 values and every intermediate in the tests.
- Go's client and OpenSSL 4.1, for all three suites (above).
- Our client and our server against each other for each suite: same secrets,
  same transcript, same two key log lines.
- Order: every out-of-sequence call on the schedule is refused.
- Two fuzzers: `ExpandLabel` never panics and returns exactly the length
  asked, and `Expand` equals the standard library's. The standard library's
  `hkdf.Expand` panics on a negative length where this code returns an error,
  so the comparison covers non-negative lengths and the negative case is
  tested on its own.
- Planted bugs: 28 deliberate mistakes, one at a time (a counter starting at 0, a
  label without its space, a skipped "derived" step, client and server labels
  swapped, SHA-256 where SHA-384 belongs, a ServerHello left out of the
  transcript, a transcript without message headers, a key log readable by
  everyone, and so on). All 28 fail the tests.
