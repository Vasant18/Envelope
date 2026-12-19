# L0: Crypto lab

Every idea TLS 1.3 is built from, in small code you can run: Diffie-Hellman,
why it needs a signature, and authenticated encryption. Nothing here is on
the real TLS path; it is the warm-up.

```
go run ./cmd/envelope lab          # every part
go run ./cmd/envelope lab mitm     # one part: dh, brute, mitm or aead
go test ./lab
```

## 1. Two sides agree on a secret without sending it (`lab dh`)

Public: a prime `p` and a generator `g`. Each side picks a private number
and sends `g^private mod p`.

| | Browser | Server |
|---|---|---|
| private | a = 6 | b = 15 |
| sends | A = 5^6 mod 23 = **8** | B = 5^15 mod 23 = **19** |
| computes | S = 19^6 mod 23 = **2** | S = 8^15 mod 23 = **2** |

Both get `g^(ab)`, because `(g^b)^a = (g^a)^b`. The wire carries 23, 5, 8
and 19; it never carries 6, 15 or 2.

`lab.Group` runs the same three lines with the 2048-bit RFC 3526 prime: the
shares become 256 bytes, the code does not change. Then the lab does it
with X25519, the curve TLS 1.3 actually uses. The arithmetic is over an
elliptic curve instead of numbers mod p, but the shape is identical, and
the shares are the 32-byte `key_exchange` values in a real ClientHello and
ServerHello.

`Group.Shared` refuses a peer share of 0, 1 or p-1. Each of those forces
the secret into a set of at most two values, whatever your private number
is. TLS stacks check the same kind of thing (X25519 refuses an all-zero
result).

## 2. Why the numbers must be big (`lab brute`)

An attacker sees `g`, `p` and `A`, and wants any `x` with `g^x = A`: the
discrete logarithm. With p = 23 that takes 7 tries. The lab times plain
trial on random 16-, 20- and 24-bit primes: roughly 50 ns per try on this
Mac, and each extra bit doubles the work. Real attacks are smarter than
trying every value (the number field sieve for finite fields), so a
2048-bit group gives about 112-bit security and X25519 about 128-bit. Both
are far beyond any computer.

## 3. Diffie-Hellman alone does not know who it is talking to (`lab mitm`)

Mallory sits on the wire and answers each side with her own share. She
ends up with one secret shared with Alice and another shared with Bob. She
decrypts Alice's card number, reads it, encrypts it again for Bob, and
both ends see working encryption. The test
`TestUnauthenticatedMITMReadsEverything` checks every step.

The fix is a signature. Bob has a long-term identity key, and Alice already
knows its public half (in TLS: from Bob's certificate, which a CA signed).
Bob signs both shares, so Mallory has two options and both fail:

- forward Bob's real signature: it covers the shares Bob saw, which are
  not the ones Alice saw;
- sign with her own key: Alice checks against Bob's key, not Mallory's.

The signed bytes copy TLS 1.3's CertificateVerify layout (RFC 8446,
section 4.4.3): 64 spaces, a context string, a zero byte, then a hash. The
spaces and the context string stop a signature made for one purpose being
replayed as another. In TLS the hash covers every handshake message so far,
not only the two shares, so Mallory cannot change any of them either.

Two keys, two jobs, and they are easy to confuse:

| Key | Lifetime | Job |
|---|---|---|
| X25519 key share | one connection, then thrown away | agree on the secret |
| Certificate key (ECDSA, Ed25519, RSA) | months, until renewed | sign the handshake, prove identity |

Because the X25519 keys are thrown away, stealing the certificate key later
does not decrypt old recordings. That is forward secrecy.

## 4. Encryption that notices tampering (`lab aead`)

TLS 1.3 encrypts records with an AEAD: AES-GCM or ChaCha20-Poly1305.
`Seal` returns the ciphertext plus a 16-byte tag. The tag covers the
ciphertext and extra data that is sent in clear (in TLS, the 5-byte record
header). `TestAEADDetectsEveryFlippedBit` flips each of the 368 bits of a
sealed message, one at a time, and every single one is refused. Changing
the header the tag covers is refused too.

The rule that has no second chance: **never reuse a nonce under one key.**
GCM encrypts by XOR with a keystream made from the key and the nonce. Two
messages with the same pair share a keystream, so `c1 XOR c2 = p1 XOR p2`.
An eavesdropper who knows or guesses one message reads the other, with no
key. TLS makes reuse impossible by building each record's nonce from a
per-connection IV XOR the record's sequence number (L5).

`KeyFromSecret` turns the DH secret into an AES key with one SHA-256. TLS
uses HKDF, with labels, separate keys for each direction and a hash of the
handshake mixed in (L4).

## Quiz

1. The wire carries `p`, `g`, `A` and `B`. What would an attacker need to
   compute the shared secret, and why can't they get it?
2. Why does `Group.Shared` refuse a peer share of 1? What would the secret
   be?
3. In the MITM run, Alice's encryption works and Bob's works. What exactly
   is wrong, then?
4. Mallory forwards Bob's real signature to Alice. Why does it fail to
   verify, when it really is Bob's signature?
5. Which key gives forward secrecy, the key share or the certificate key?
   What does an attacker who steals the certificate key next year get?
6. A record's 5-byte header is sent in clear. Why does it still go into
   `Seal` as additional data?
7. You see two GCM ciphertexts sent under the same key and nonce. You know
   the first message starts with `GET / HTTP/1.1`. What do you learn?
8. Why does TLS use DH to agree on a key, and AES-GCM to send the data,
   instead of one of them for both?
