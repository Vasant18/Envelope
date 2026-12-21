# L5: Record protection

Up to the ServerHello every record is plaintext. From the next one on, each is
encrypted and authenticated, and from outside nothing about it is left but its
size: it all looks like `17 03 03 <length>` followed by noise. This level builds
the sealing and opening of those records, and a command that, given a capture
and the key log, reads the whole conversation back.

```
go test ./...
go run ./cmd/envelope decrypt -keylog testdata/decrypt/openssl41-aes128-gcm.keys \
    testdata/decrypt/openssl41-aes128-gcm-client.bin testdata/decrypt/openssl41-aes128-gcm-server.bin
```

## 1. What a protected record holds

```
17 03 03 00 35                      header: application_data, 0x0303, 53 bytes follow
75 ec 4d c2 38 cc e6 0b ...         ciphertext of: content || real type || padding
...                                 16-byte tag
```

That is the client's Finished record in RFC 8448. Opened, the 53 bytes are:

```
14 00 00 20 a8 ec 43 6d ...         the Finished message, 36 bytes
16                                  the real content type: handshake
                                    (no padding)
                                    + 16 bytes of tag  =  36 + 1 + 16 = 53
```

The outer type is always `application_data`, whatever is inside: a handshake
message, an alert or data. The real type is the last non-zero byte of the
decrypted block, and any zeros after it are padding. A change_cipher_spec is
never sent under protection, and a block of only zeros has no type, so the
receiver refuses it (`unexpected_message`).

The ciphertext is made by an AEAD, AES-GCM or ChaCha20-Poly1305, with:

- **the key and IV** from the traffic secret (the key schedule level);
- **the nonce**, the record's count (64 bits, starting at 0 for each key) padded
  on the left with zeros to 12 bytes and XORed with the IV. No two records
  under one key share a count, so none share a nonce, which is the one rule
  an AEAD cannot survive breaking: the crypto lab showed a reused nonce
  giving up the plaintext. The test `TestNonceIsTheIVXORedWithTheCount` pins the
  layout;
- **the additional data**, the record's own 5-byte header. It travels in the clear
  and is authenticated, so a changed version or length fails like a changed
  byte of data (`TestEveryBitOfARecordIsAuthenticated` flips every bit of a
  record, header included).

## 2. Order, replay and loss

The count is not sent. Each side counts the records it has sealed or opened. So
a record that arrives out of order, twice, or after one went missing, opens
under the wrong nonce and fails the tag. TLS needs no sequence number on
the wire to notice any of that: `bad_record_mac`, and the connection ends. After
any failed record the counts no longer agree, so the connection cannot be
continued, and `Protector` says so.

## 3. Padding hides the lengths the tap measured

The record layer level's tap showed that the sizes of the server's protected
records, 51, 382, 96 and 69 bytes, spelled out EncryptedExtensions, a
certificate, CertificateVerify and Finished. TLS 1.3 lets the sender add zeros
after the type byte to blunt that. `Writer.PadBlock` pads each record to a
multiple of a block size; the test sends contents of 1, 20, 100, 200 and 250
bytes with a block of 256 and gets five records of the same length.

Padding costs bandwidth, and the record limit caps it: content of the maximum
2^14 bytes can only grow by 239 more.

## 4. Limits

| Limit | Value |
|---|---|
| content of one record | 2^14 = 16384 bytes |
| encrypted record | 2^14 + 256, so content, type, padding and tag fit |
| padding after full content | 239 bytes |
| AES-GCM, records under one key | about 2^24.5 = 23.7 million; then a KeyUpdate is required |
| ChaCha20-Poly1305, records under one key | none before the 64-bit count would wrap |

`Protector.Seal` returns `ErrKeyUpdateRequired` at the limit and does not use a
count; the KeyUpdate itself is a later level.

## 5. Faults and their alerts

| Fault | Alert |
|---|---|
| a plaintext record (other than the one-byte dummy) after keys changed | `unexpected_message` |
| a tag that does not verify: bit flip, wrong order, replay, other key, header change | `bad_record_mac` |
| a record too short to hold a tag and a type | `bad_record_mac` |
| a protected record over 2^14 + 256 | `record_overflow` |
| nothing but padding, an unknown inner type, or change_cipher_spec | `unexpected_message` |
| content over 2^14 after decrypting | `record_overflow` |

`ProtectedReader` plugs this into the handshake message reader: a
handshake message may span several protected records, and an alert inside
protection ends the handshake as it would in the clear.

## 6. ChaCha20-Poly1305, written out

TLS 1.3 requires AES-GCM and offers ChaCha20-Poly1305 for machines without AES
hardware. The Go standard library has AES-GCM and does **not** have
ChaCha20-Poly1305: its only copy is a vendored internal one that programs cannot
import. So `chacha20poly1305/` is written here from RFC 8439:

- **ChaCha20:** a 4x4 grid of 32-bit words (four constants, the key, a block
  counter and the nonce), twenty rounds of add, XOR and rotate, added to the
  starting grid; the 64 bytes that come out are XORed with the data. The same
  steps in the same order whatever the key, so no timing differs with it.
- **Poly1305:** the message as 16-byte blocks, each with a 1 bit added at the
  top, taken as coefficients of a polynomial evaluated at a secret point `r`
  modulo 2^130 - 5, plus a second secret `s`. Numbers are held in five 26-bit
  limbs so that every product fits 64 bits, and the final subtraction of the
  prime is done with a mask, not a branch.
- **The AEAD:** block 0 of the ChaCha20 stream gives the one-time Poly1305
  key; the data is encrypted from block 1; the tag covers the associated data
  and ciphertext, each padded to 16 bytes, and their two lengths.

This is the only cipher in the project that is not from the standard library.
The standard library's own ciphers are better tested and faster, and this one is
here only because TLS 1.3 needs the suite. It has no secret-dependent branches or
table lookups, and it has not been audited: it is not for use outside this
project.

It is checked against more than itself:

- **RFC 8439:** the quarter round, 5 keystream blocks, 3 encryptions, all 11
  Poly1305 vectors (several are built to force the final reduction and every
  carry), 3 key generations, the AEAD example and the decryption example, read
  from the RFC's text by `internal/rfc8439/extract.py`.
- **OpenSSL 4.1:** 60 random ChaCha20 cases (with large counters and every
  length around the block size) and 60 random Poly1305 cases, with OpenSSL's
  answers stored in `chacha20poly1305/testdata`.
- **A second Poly1305:** the RFC's pseudocode over `math/big`, a different
  kind of arithmetic, run on 3000 random keys and messages (keys of all ones and
  messages of all `0xff` included) and in a fuzzer. The reference reproduces the
  RFC's own vectors first.
- **Tampering:** every bit of the sealed example, of the associated data, of the
  nonce and of the key, one at a time, makes `Open` refuse.
- **Real records:** it opens the ChaCha20-Poly1305 records of an OpenSSL 4.1
  connection, and both Finished messages inside check out.

## 7. RFC 8448's records, byte for byte

RFC 8448 prints the encrypted records of its handshake. `TestRFC8448Records`
seals the same content under the same keys and compares the bytes: the 679-byte
server flight (EncryptedExtensions, Certificate, CertificateVerify and Finished
in one record), the client's Finished, a session ticket, application data from each
side, and both closing alerts. The counts matter: the server's ticket, data and
alert are records 0, 1 and 2 of its application key, the client's data and alert
are 0 and 1, and each record only comes out right at its own count. All seven
match, and all seven open back to what the RFC says they contain.

## 8. `envelope decrypt`: reading a conversation back

Given the two directions of a capture (the files `envelope tap -save` writes)
and a key log, it decrypts every record, follows the key changes, and prints the
conversation. This is an OpenSSL 4.1 client fetching a file, with AES-128-GCM:

```
client → server
  #1   1489 bytes  plaintext         ClientHello (1480 bytes): server name "localhost", 1 cipher suite(s)
  #2      6 bytes  plaintext         change_cipher_spec: ...
  #3     58 bytes  handshake keys #0   Finished (32 bytes)  ✓ verify_data matches the transcript
  #4     49 bytes  application keys #0   application_data, 27 bytes: "GET /hello.txt HTTP/1.0\r\n\r\n"
  #5     24 bytes  application keys #1   alert: warning close_notify

server → client
  #1   1215 bytes  plaintext         ServerHello (1206 bytes): TLS_AES_128_GCM_SHA256 (0x1301), key share X25519MLKEM768 (0x11ec)
  #3     28 bytes  handshake keys #0   EncryptedExtensions (2 bytes): no extensions
  #4    388 bytes  handshake keys #1   Certificate (362 bytes): 1 certificate(s): 353 bytes
  #5    101 bytes  handshake keys #2   CertificateVerify (75 bytes): ecdsa_secp256r1_sha256 (0x0403), signature of 71 bytes
  #6     58 bytes  handshake keys #3   Finished (32 bytes)  ✓ verify_data matches the transcript
  #9     85 bytes  application keys #2   application_data, 63 bytes: "Hello from the Envelope test server. ..."
```

The `✓` is a check of its own. The command recomputes each Finished from the
transcript, ClientHello, then the server's messages through its Finished, then
the client's, under the key from the handshake secret, and compares it with what
the peer sent. That is the schedule, the transcript order, the hash and the
record cipher all agreeing with a real implementation, on real bytes.

This is also what any party holding the keys sees, which is the answer to the
chat's question about a WAF: whoever terminates the TLS connection holds the
keys, and the plaintext, the passwords and card numbers in it, is theirs.
Without the keys, a capture is a list of lengths.

## 9. How it is checked

- RFC 8448's seven encrypted records, sealed and opened.
- Three real OpenSSL 4.1 conversations, one per cipher suite (`testdata/decrypt`,
  with the key logs OpenSSL wrote): every protected record decrypts, the page the
  server sent is found in the plaintext, and both Finished messages verify.
- A live conversation between Go's TLS client and server, captured as it
  went by and decrypted with Go's key log.
- Wrong keys: another connection's key log, a secret changed by one digit, a
  malformed line, a record changed in place, a capture cut short, streams
  swapped. Each is an error, and the records before the damage still print.
- A transcript changed by one byte is flagged `✗`, not accepted.
- A KeyUpdate in the data: the sender moves to the next traffic secret and the
  command follows it.
- Two fuzzers on `Open` and on `Seal` followed by `Open`.
- Planted bugs: 31 deliberate mistakes, one at a time (a rotation by 15, a
  block counter that never advances, a tag that is not checked or only partly,
  no final reduction in Poly1305, a nonce that ignores the count, a header or
  version outside the authenticated data, padding not stripped,
  change_cipher_spec accepted under protection, a key of the wrong length
  for the suite, the key change taken at the wrong message, and so on). All 31
  fail the tests; two slipped through at first and got tests of their own.
