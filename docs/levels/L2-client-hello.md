# L2: The ClientHello and `envelope sniff`

The ClientHello is the first thing a TLS client sends, and it is sent in the
clear: there are no keys yet. Everything a client announces about itself, who
it wants to talk to, which versions and ciphers it speaks, which key it offers
for the key exchange, is readable by every router on the path and by every
WAF. This level decodes it, strictly, and turns it into a fingerprint.

```
go test ./...
go run ./cmd/envelope sniff testdata/clienthello/go-1.27.bin      # decode a saved ClientHello
go run ./cmd/envelope sniff -listen 127.0.0.1:17703               # then point any client at it:
curl -k https://127.0.0.1:17703/
openssl s_client -connect 127.0.0.1:17703 -servername example.com
```

`sniff -listen` is a TLS server that never finishes a handshake. It reads the
ClientHello, prints it, and answers with a fatal `handshake_failure` alert, so
the client reports an error and moves on. `-save prefix` keeps the bytes it
read.

## 1. The layout

The first record of the X25519-only OpenSSL handshake, from
`testdata/records`, with the record header and message header taken off:

```
03 03                          legacy_version: 0x0303, TLS 1.2
35 ef 02 ea e7 40 ... (32 B)   random
20 ab 71 cf 77 31 ... (32 B)   legacy_session_id: length 0x20, then 32 bytes
00 06  13 02 13 03 13 01       cipher_suites: 6 bytes, three suites
01 00                          legacy_compression_methods: one method, null
00 a5                          extensions: 165 bytes follow
   00 0a 00 04 00 02 00 1d       supported_groups: x25519
   00 23 00 00                   session_ticket: empty
   ...
   00 33 00 26 00 24 00 1d 00 20 ...   key_share: x25519, 32 bytes
   00 00 00 0e 00 0c 00 00 09 ...      server_name: "localhost"
```

Everything is a length-prefixed vector: a 1-byte length for the session id
and compression methods, a 2-byte length for the cipher suites and for the
extension block, and for each extension its own 2-byte type and 2-byte
length. A parser never has to guess where something ends, which is also what
makes a parser safe to write: each length is checked against what is left
before anything is read.

## 2. Frozen fields, and the extensions that carry the truth

Three fields exist only to keep old software happy:

| Field | What it holds now | Why it is there |
|---|---|---|
| `legacy_version` | always `0x0303` | TLS 1.2 servers reject a version they do not know; the real offer is in `supported_versions` |
| `legacy_session_id` | 32 random bytes (or empty) | the server echoes it, so the handshake looks like a resumed TLS 1.2 one to middleboxes |
| `legacy_compression_methods` | `00` (null) | compression was removed after CRIME; the field must still be there |

Every captured client (curl, Go, Python, OpenSSL) sends those values.
The decisions are in the extensions:

| Extension | What it says |
|---|---|
| `server_name` (0) | the host name the client wants, so one IP can serve many sites. It is the reason a WAF can pick a certificate before decrypting anything |
| `supported_versions` (43) | the real versions offered, TLS 1.3 first |
| `supported_groups` (10) | the key exchange groups the client can do |
| `key_share` (51) | the client's public share for one or more of them: the `A` of the chat's Diffie-Hellman example, sent in the first message to save a round trip |
| `signature_algorithms` (13) | what it can verify in the server's CertificateVerify |
| `application_layer_protocol_negotiation` (16) | `h2`, `http/1.1`: the protocol that will run inside TLS |
| `psk_key_exchange_modes` (45), `pre_shared_key` (41) | resumption; `pre_shared_key` must be the last extension |
| `padding` (21) | zeros, used to push a ClientHello past a size some old servers mishandled |

The size of the `key_share` is where the post-quantum change shows. X25519's
share is 32 bytes. The hybrid `X25519MLKEM768` share is 1216: a 1184-byte
ML-KEM-768 public key plus the 32-byte X25519 key. OpenSSL 4.1, Go 1.27 and
Python's OpenSSL 3.6 all send it first, and their ClientHellos are about 1.5 KB
instead of a few hundred bytes. (The server's side of this, 1088 bytes of
ML-KEM ciphertext, was measured in the record layer level.)

## 3. Reading it safely

`handshake.ParseClientHello` is the first parser in this project that reads
attacker-controlled structure, and it is strict:

- **Lengths.** Every vector is checked against the bytes left. The tests cut
  every captured ClientHello at every byte; each cut is refused with
  `decode_error`, except the one place where a ClientHello legitimately ends,
  right after the compression methods (TLS 1.2 clients without extensions).
- **Rules from the RFC**, each refused with `illegal_parameter`: an extension
  sent twice; `pre_shared_key` not last; two key shares for one group; more
  identities than binders; two host names.
- **Host names are visible ASCII only.** A name goes to a log and a terminal;
  a control byte in it is refused. ALPN names can be any bytes, so `sniff`
  prints everything it took from the network quoted (`%q`): a test sends an
  ALPN name made of terminal escape sequences and checks no raw escape byte
  reaches the output. A WAF that logs SNI or ALPN unescaped has the same
  hole.
- **Unknown extensions and GREASE are kept**, in order, untouched. A parser
  that dropped what it did not understand could not re-encode, and a client
  has to be able to forward them.
- **No aliasing.** The result is a copy; changing the input afterwards changes
  nothing.

`Marshal` is the inverse, and the strongest check on the parser: all ten
captured ClientHellos re-encode to exactly the bytes they came from, and the
fuzzer asserts that anything the parser accepts re-encodes identically.
`ClientHello.Marshal` and the extension builders (`ServerNameExtension`,
`KeyShareExtension`, ...) are also what the client in a later level uses to
send its own.

## 4. GREASE

Every real browser puts values like `0x0a0a`, `0x1a1a`, ... `0xfafa` in its
cipher suites, extension types, groups, versions and key shares. They are
reserved, mean nothing, and exist to be ignored: a server that rejects an
unknown value breaks the first day it meets one, so clients keep sending them
to find such servers early. The code treats the 16 GREASE values as
`IsGREASE` and the fingerprints skip them.

## 5. Fingerprints: JA3 and JA4

A client's ClientHello is a signature of its TLS library and settings. A WAF
can use it to tell what is really connecting: a request that says
`User-Agent: Chrome` but fingerprints as Go's `crypto/tls` is not Chrome.

**JA3** (2017) joins five lists, in the order sent, with GREASE removed:
`version,ciphers,extensions,groups,point formats`, and takes the MD5.

**JA4** (FoxIO, 2023) fixes its main weakness. Chrome shuffles its extension
order on every connection, so JA3 changed every time. JA4 is three parts,
`t13d1516h2_8daaf6152771_02713d6af862`:

| Part | Content |
|---|---|
| `t13d1516h2` | `t` TCP (`q` QUIC); `13` highest version in `supported_versions`; `d` an SNI is present (`i` if not); `15` cipher suites and `16` extensions, GREASE not counted; `h2` first and last character of the first ALPN value (`00` if none) |
| `8daaf6152771` | first 12 hex digits of SHA-256 of the cipher suites, sorted |
| `02713d6af862` | the same of the extension types, sorted, SNI and ALPN left out, then `_` and the signature algorithms in the order sent |

Sorting is the whole trick, and `TestShuffledExtensionsKeepJA4ButNotJA3`
shows it: 50 random shuffles of a Chrome-shaped ClientHello keep the JA4 every
time and change the JA3 in nearly all of them (the test requires 45).

The implementation is checked against numbers that other people published,
not against itself: a ClientHello with Chrome's cipher suites, extensions and
signature algorithms hashes to Chrome's published
`t13d1516h2_8daaf6152771_02713d6af862` (and `..._d8a2da3f94cd` with the newer
`application_settings` code point), and the JA3 project's own example,
`769,47-53-5-10-...,0-10-11,23-24-25,0`, hashes to its published
`ada70206e40642a3e4461f35503241d5`. The ALPN rules are tested with the
examples from the JA4 specification (`0xAB 0xCD` gives `ad`).

A fingerprint is a hint. It is easy for a client library to imitate another's,
and many different programs share one: every Chromium-based browser has the
same JA4. It is useful as one signal among several, not as an identity.

## 6. What real clients send

All captured by `sniff -listen` on this machine, to localhost:

| Client | ClientHello | Suites | Key shares | ALPN | JA4 |
|---|---|---|---|---|---|
| curl 8.14 (macOS SecureTransport), http/1.1 | 311 B | 49 | x25519 | `http/1.1` | `t13d4907h1_0d8feac7bc37_7395dae3b2f3` |
| curl 8.14, `--http2` | 314 B | 49 | x25519 | `h2`, `http/1.1` | `t13d4907h2_0d8feac7bc37_7395dae3b2f3` |
| Go 1.27 | 1520 B | 13 | X25519MLKEM768 + x25519 | `h2`, `http/1.1` | `t13d1312h2_f57a46bbacb6_f50d94e863eb` |
| Python 3.14 (OpenSSL 3.6) | 1527 B | 17 | X25519MLKEM768 + x25519 | `h2`, `http/1.1` | `t13d1712h2_ab0a1bf427ad_8e6e362c5eac` |
| OpenSSL 4.1 s_client | 1567 B | 30 | X25519MLKEM768 + x25519 | none | `t13d301100_1d37bd780c83_e44827223d20` |
| OpenSSL 4.1, `-tls1_2` | 206 B | 27 | none | none | `t12d270800_a2460661a67a_36cef8aed422` |

Things to notice:

1. **The two curl runs differ in one part of the JA4.** Asking for HTTP/2
   changes the ALPN character pair and nothing else; the cipher and extension
   hashes are identical.
2. **System curl is the oldest client here.** It offers TLS 1.0 and 1.1, RC4,
   3DES and Camellia suites, 49 in all, and only x25519. A WAF policy that
   blocks old protocol versions or weak suites at the TLS layer needs exactly
   this decoding to see it.
3. **A TLS 1.2-only client has no `key_share`.** TLS 1.2 does its key exchange
   in the second flight, so there is nothing to offer in the first.
4. **Extension order is not alphabetical, and differs per library**: Go starts
   with `server_name`, OpenSSL ends with it, curl puts `supported_versions`
   first. That order is part of JA3 and not of JA4.

## 7. How it is checked

- **Real traffic.** Ten ClientHellos: seven in `testdata/clienthello` (curl
  twice, Go, Python, three from OpenSSL 4.1) and the three client sides in
  `testdata/records`. All parse, re-encode to the same bytes, and have their
  fields asserted by name.
- **Outside numbers.** The Chrome JA4 pair and the JA3 example above.
- **Properties.** Every cut of every capture is refused; a table of 26
  extension cases checks the alert each fault gets and that the message names
  the extension.
- **Fuzzing.** `FuzzParseClientHello`, seeded with the captures: 1.35 million
  runs in 40 seconds, no panic, every accepted message re-encodes identically
  and fingerprints without error.
- **The command.** In-process tests run Go's TLS client against the listener,
  and send hostile hellos (escape sequences, a repeated extension, a truncated
  message, a record over the limit, plain HTTP, a silent client, a hello
  split across 7 records), and check both what is printed and which alert
  goes back.
