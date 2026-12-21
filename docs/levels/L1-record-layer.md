# L1: The record layer

Every byte TLS sends travels inside a record: a 5-byte header and a
fragment. This level builds the framing, checks it against real OpenSSL
traffic, and gives you a tool, `envelope tap`, that prints the records of
any TLS connection.

```
go test ./...                       # record/ and the tap
go run ./cmd/envelope records testdata/records/openssl41-tls13-x25519-server.bin
scripts/tap.sh                      # real openssl and curl through the tap
go run ./cmd/envelope tap -target example.com:443     # then: openssl s_client -connect 127.0.0.1:17701 -servername example.com
```

## 1. Why TLS needs records at all

TCP delivers a stream of bytes. It has no messages: one `write` of 100 bytes
may arrive as 60 and 40, and two writes may arrive as one read. TLS has to
know where one protected unit ends, because each unit is encrypted and
authenticated on its own, and a unit can only be checked once all of it has
arrived. So TLS cuts the stream into **records**.

```
 0        1   2        3   4        5
+--------+-------------+-------------+----------------------+
|  type  |   version   |   length    |  fragment (length B) |
+--------+-------------+-------------+----------------------+
  1 byte     2 bytes       2 bytes
```

The first bytes of a real handshake, from `testdata/records`:

```
client →  16 03 01 00 f8  01 00 00 f4 03 03 35 ef 02 ea ...
          │  │     │      └ the fragment: a ClientHello (type 01, length 0x0000f4)
          │  │     └ length 0x00f8 = 248 bytes
          │  └ version 0x0301
          └ type 0x16 = 22 = handshake

server →  16 03 03 00 7a  02 00 00 76 03 03 df 0f fa ...   a ServerHello, 122 bytes
          14 03 03 00 01  01                                 change_cipher_spec, 1 byte
          17 03 03 00 33  ...                                application_data, 51 bytes
```

## 2. The four types

| Byte | Type | What the fragment is |
|---|---|---|
| 20 (`14`) | change_cipher_spec | a single byte `01`; a leftover, see below |
| 21 (`15`) | alert | two bytes: level, description |
| 22 (`16`) | handshake | one or more handshake messages, or part of one |
| 23 (`17`) | application_data | your HTTP bytes, or (TLS 1.3) any protected record |

`17 03 03` is the header you see most on the wire, and it is the answer to
the question in the chat about what encrypted bytes look like: the first
five bytes are in the clear and say how long the ciphertext is.

## 3. The version field is not the version

`legacy_record_version` is `0x0303` (the number TLS 1.2 had) on every TLS 1.3
record, except that a client's very first ClientHello may carry `0x0301`.
It is frozen because early TLS 1.3 experiments with a new number in this
field broke middleboxes that rejected values they did not know. The real
version is negotiated inside the handshake (an extension, in the next
level). A receiver ignores everything in the field but the major byte `03`.

The reader enforces exactly that: major byte 3 or the record is refused
(`protocol_version`); the minor byte is read and ignored.

## 4. Limits, and why the length is checked first

A fragment may hold at most 2^14 = 16384 bytes of plaintext. A protected
record may be 256 bytes longer, which leaves room for the inner content
type, padding and the 16-byte authentication tag. A peer that sends more is
sent `record_overflow`.

The limit is a security feature as well as a convenience. The header is 5
bytes long and says "the body is 65535 bytes": if the receiver allocated that
and waited for it, a thousand such headers would cost 64 MB. `Reader.Read`
therefore looks at the header alone, and refuses a bad length **before it
reads or allocates anything** (`TestOversizeIsRefusedBeforeReadingTheBody`:
the input ends right after the header, and the answer is still an overflow,
not a truncation).

A receiver must also hold a whole record before it can give any of it to the
application. The tag at the end covers the fragment, so the first byte is
not trustworthy until the last one has arrived. That is what "request
buffers" meant in the chat, and the 2^14 limit is what bounds them.

The limit depends on whether records are protected. `Reader.Limit` starts at
the larger value; set it to 2^14 while records are still plaintext.

## 5. Alerts

An alert is exactly two bytes: a level and a description. TLS 1.3 ignores
the level. Of the alerts, only `close_notify` and `user_canceled` just end
the connection; every other alert is fatal even if its level byte says
`warning` (`TestOnlyTwoAlertsAreClosures` checks all 256 values).

`record.Error` carries the alert to send for each fault the reader finds:

| Fault | Alert |
|---|---|
| unknown content type | `unexpected_message` |
| major version not 3 | `protocol_version` |
| fragment over the limit | `record_overflow` |
| alert fragment not 2 bytes | `decode_error` |
| handshake message over the cap | `illegal_parameter` |

The first bytes of a connection get special treatment. If they spell
`GET `, `POST` and so on, the client is speaking HTTP to a TLS port, a
common mistake, and an alert would mean nothing to it: the reader returns
`ErrPlainHTTP` (Go's HTTP server answers such a client with a plain-text
"client sent an HTTP request to an HTTPS server" for the same reason). Bytes
that are neither TLS nor HTTP give `ErrNotTLS`.

## 6. Handshake messages are not records

A handshake record's fragment holds handshake messages: a 4-byte header
(type, 3-byte length) and a body. The two layers have different boundaries:

- **One record, several messages.** A server flight often packs
  EncryptedExtensions, Certificate and Finished into one fragment.
- **One message, several records.** A certificate chain of 20 KB cannot fit
  in one record. The message is cut at the record limit.
- **A header split in the middle.** TCP, and records, can cut anywhere, even
  inside the 4-byte message header.

`MessageReader` reassembles. It keeps a buffer, and it checks a message's
declared length as soon as the header is complete, before the body arrives,
against `MaxMessage` (64 KiB by default): the buffer can never hold more than
one capped message plus one record, whatever the peer sends. This is the same
rule as for records, one layer up. A message may not span a key change
either: `AtBoundary` fails if bytes of an unfinished message are held back
when the keys are about to change.

Each `Message` keeps `Raw`, its header and body exactly as received, because
the key schedule hashes the handshake byte for byte (the transcript).

The one-byte change_cipher_spec is a fossil. TLS 1.2 used it to say "the next
records are encrypted". TLS 1.3 dropped the meaning, but some middleboxes
choked on a handshake without it, so a TLS 1.3 peer sends one anyway,
right after its first handshake flight, and the receiver must ignore it. The
reader drops it only if `AllowCompatCCS` is set, only if it is exactly the
byte `01`, and never in the middle of a message.

## 7. What the tap shows

`envelope tap` sits between a client and a server on loopback. It does no
TLS: client and server handshake with each other and the tap reads the same
bytes, as a network observer would. `scripts/tap.sh` runs OpenSSL 4.1 and
curl through it; this is OpenSSL against an OpenSSL server, TLS 1.3, X25519
only:

```
[2] c→s #1  handshake          0x0301  len   248  ClientHello(244)
[2] s→c #1  handshake          0x0303  len   122  ServerHello(118)
[2] s→c #2  change_cipher_spec 0x0303  len     1  switch to encrypted records (a dummy in TLS 1.3, which ignores it)
[2] s→c #3  application_data   0x0303  len    51  encrypted
[2] s→c #4  application_data   0x0303  len   382  encrypted
[2] s→c #5  application_data   0x0303  len    96  encrypted
[2] s→c #6  application_data   0x0303  len    69  encrypted
[2] c→s #2  change_cipher_spec 0x0303  len     1  ...
[2] c→s #3  application_data   0x0303  len    69  encrypted
```

Things to see in it:

1. **Only the first two handshake messages are readable.** ClientHello and
   ServerHello are plaintext, because the keys do not exist yet. Everything
   after the ServerHello, including the certificate, is protected, and its
   record type is `application_data`. TLS 1.3 hides the real type inside the
   ciphertext (the record protection level). Compare TLS 1.2, where the
   tap names ServerHello, Certificate, ServerKeyExchange and ServerHelloDone
   in the clear: anyone on the path can read who the server is. (The name the
   client asks for, SNI, is in the ClientHello and is readable in both.)
2. **Sizes leak.** The four protected server records are 51, 382, 96 and 69
   bytes. Subtract 17 (the inner type byte and the 16-byte tag): 34, 365, 79
   and 52 bytes. That is EncryptedExtensions, a Certificate with one 352-byte
   certificate, a CertificateVerify with a 71-byte ECDSA signature, and a
   Finished of a 48-byte HMAC plus its header. OpenSSL puts each message in
   its own record, so the record sizes spell the handshake. TLS 1.3 allows
   padding to hide this; OpenSSL does not use it here.
3. **The hybrid key exchange has a price.** By default OpenSSL 4.1 offers
   X25519MLKEM768. The same handshake then reads `ClientHello(1484)` and
   `ServerHello(1206)` instead of 244 and 118: ML-KEM-768 adds a 1184-byte
   public key going out and a 1088-byte ciphertext coming back
   (`TestCapturedHybridCostsKilobytes` checks the 1088 to the byte; the
   public key is larger than the ciphertext, so the ClientHello grows more). A
   ClientHello that fitted one packet now needs two. It is not
   a lab setting: a tap on `example.com:443` showed `ServerHello(1206)`, so
   that site already answers with the hybrid.
4. **The last 19 bytes are `close_notify`.** An alert is 2 bytes; add the
   inner type and the tag, and 19 is the whole protected record. Both sides
   send one.
5. **Plain HTTP to the TLS port** prints
   `stopped reading records: record: peer sent a plain HTTP request to a TLS port`,
   and the tap still relays the bytes: it never breaks a connection it
   cannot parse.

`envelope records` prints the same table from a saved stream, so a capture
from Wireshark (right-click a TCP stream, "Copy as Hex Stream"; use `-hex`)
or from `tap -save` can be read without a network.

## 8. How it is checked

- **Real traffic.** `testdata/records` holds six streams, a client and a
  server for three OpenSSL 4.1 handshakes (hybrid TLS 1.3, X25519-only TLS 1.3,
  TLS 1.2), taken with the tap. Tests parse every record, check each re-encodes
  to the same bytes, check the message sequence of the TLS 1.2 handshake
  (ServerHello, Certificate, ServerKeyExchange, ServerHelloDone,
  NewSessionTicket), and check that in TLS 1.3 every record after the
  ServerHello is `application_data` of at least 17 bytes.
- **Go's crypto/tls.** Tap tests run Go's TLS 1.3 and TLS 1.2 clients and
  servers through the relay and check what it printed.
- **Properties.** 200 random flights, cut into records of random sizes, come
  back identical. A reader fed one byte at a time still works.
- **Fuzzing.** `FuzzReader`, `FuzzMessageReader` and `FuzzSplitMessages`
  (seeded with the real captures) assert: no panics, every record re-encodes
  to the bytes it came from, the buffer stays bounded.
- **Planted bugs.** 15 deliberate mistakes were put in one at a time (no
  length check, no plain-HTTP detection, a writer that never splits, a writer
  that reallocates for every record, CCS accepted mid-message, a message cap
  removed, and so on). 14 failed the tests; the other changed nothing
  observable.

## Quiz

1. TCP can hand the receiver 60 bytes and then 40 of a 100-byte write. What
   would TLS do wrong without records?
2. A header says `17 03 03 ff ff`. What does `Reader.Read` do, and what
   should the server send before closing? Why does it not wait for the
   65535 bytes?
3. Why can a receiver not pass the first byte of a record to the application
   before the last byte arrives?
4. The ServerHello record in a TLS 1.3 handshake has version `0x0303`. Where
   is the real version?
5. A 20 KB Certificate message is sent. How many records, and what is in the
   second one? What does the receiver do with the 4-byte header if the first
   record ends after 2 bytes of it?
6. The server's protected records are 51, 382, 96 and 69 bytes. Which
   handshake messages are they, and what does an eavesdropper learn from the
   sizes alone?
7. Why must a handshake message not straddle a key change? What alert does a
   peer get that does that?
8. An alert arrives with level `warning` and description `handshake_failure`.
   Can the connection continue?
9. The hybrid ServerHello is 1088 bytes longer than the X25519 one. Where do
   they come from, and why is the ClientHello's increase larger?
10. The tap prints a `change_cipher_spec` in a TLS 1.3 handshake. What does
    it do there?
