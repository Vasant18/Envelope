# Progress

| Part | Status | Note |
|---|---|---|
| Crypto lab | done | [crypto-lab](docs/crypto-lab.md) |
| Record layer | done | [record-layer](docs/record-layer.md) |
| ClientHello and `envelope sniff` | done | [client-hello](docs/client-hello.md) |
| Key exchange | done | [key-exchange](docs/key-exchange.md) |
| Key schedule | done | [key-schedule](docs/key-schedule.md) |
| Record protection | done | [record-protection](docs/record-protection.md) |
| Server, end to end | done | [server](docs/server.md) |
| Client, end to end | done | [client](docs/client.md) |
| Attack lab | done | [attacks](docs/attacks.md) |
| Robustness | done | [robustness](docs/robustness.md) |
| Post-quantum hybrid | done | [post-quantum](docs/post-quantum.md) |
| Resumption | done | [resumption](docs/resumption.md) |
| Termination in front of a backend | done | [termination](docs/termination.md) |
| Performance numbers | done | [performance](docs/performance.md) |

## Crypto lab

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

## Record layer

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

## ClientHello and `envelope sniff`

Built `handshake/`:

- `ParseClientHello`: strict decoding of every vector, the RFC's rules
  (duplicate extensions, `pre_shared_key` last, one key share per group,
  matching identities and binders, one host name), host names limited to
  visible ASCII, results that do not alias the input, a decode error or
  illegal parameter with the alert to send.
- Typed views of server_name, supported_versions, supported_groups,
  signature_algorithms(_cert), ALPN, key_share, psk modes, pre_shared_key,
  ec_point_formats, compress_certificate, record_size_limit, cookie, padding;
  every other extension, and GREASE, kept as sent.
- `Marshal` and the extension builders: the inverse, for the client later.
- Name tables for suites, groups, signature schemes, versions and extensions.
- JA3 and JA4.

Built the tool: `envelope sniff <file>` decodes a saved ClientHello;
`envelope sniff -listen addr` waits for a client, prints its ClientHello, and
answers with a fatal handshake_failure alert (`-save` keeps the bytes).
Network-sourced strings are printed quoted.

Checked:

- ten real ClientHellos (curl, Go, Python, OpenSSL 4.1 in four forms), all
  re-encoding to the same bytes;
- JA4 against Chrome's published `t13d1516h2_8daaf6152771_02713d6af862` and
  `..._d8a2da3f94cd`, JA3 against the JA3 project's example;
- every cut of every capture refused; 26 extension rule cases;
- `FuzzParseClientHello`: 1.35 million runs, accepted input re-encodes
  identically;
- the listener against Go's TLS client and hostile hellos (escape sequences,
  repeated extension, truncated message, oversize record, plain HTTP, silent
  client, hello split over 7 records);
- findings: Go, Python and OpenSSL 4.1 all offer X25519MLKEM768 first, which
  makes their ClientHello about 1.5 KB against 311 bytes for the macOS system
  curl; that curl still offers TLS 1.0, RC4 and 3DES.

## Key exchange

Built:

- `lab.X25519`: the RFC 7748 ladder by hand over `math/big`, for reading and
  for checking `crypto/ecdh`; `envelope lab x25519` shows the RFC's example.
- `handshake.ParseServerHello`, `Marshal`, builders: both forms, ServerHello
  and HelloRetryRequest (the fixed random, a bare group in the key_share), the
  downgrade markers, selected identity and cookie.
- `tls13/`: `Negotiate` (version, compression, cipher suite, group, share
  checks, small-order shares refused, key generation, the ServerHello), the
  client's `NewClient` and `ProcessServerHello` (every check RFC 8446 puts on a
  ServerHello), `ServeKeyExchange` (read the ClientHello, answer with the
  ServerHello and the dummy change_cipher_spec, or with the alert for the
  fault). Groups: x25519 and P-256. HelloRetryRequest is not sent; the
  case ends with `handshake_failure`.
- `envelope keyx` (both ends in one process) and `envelope keyx -listen`.

Checked:

- RFC 7748's vectors (1 and 1000 iterations, the Alice and Bob exchange);
  200 random pairs and 200 arbitrary points against `crypto/ecdh`; the
  small-order points;
- the secret from `crypto/ecdh` equals the hand-written ladder's in a full
  client and server exchange;
- Go's TLS client accepts our ServerHello for its default groups, x25519
  and P-256 (its key log gets the handshake secrets), and does not for one
  with a wrong session id;
- OpenSSL 4.1 does the same in `scripts/keyx.sh` (`-keylogfile`), and gets
  the right alert for the hybrid alone, TLS 1.2 only, and a group with no
  share; curl is answered;
- all eight TLS 1.3 captures negotiate x25519 (OpenSSL's, Go's and Python's
  hybrid ClientHellos carry an x25519 share too); the TLS 1.2 one is refused;
- the TLS 1.2 capture's ServerHello carries the downgrade marker;
- `FuzzParseServerHello` and `FuzzNegotiate`;
- 25 planted bugs, all caught (one needed a new test).

## Key schedule

Built `keysched/`:

- HKDF by hand (`Extract`, `Expand`) over HMAC, generic over the hash;
  `ExpandLabel` and `DeriveSecret` with the `tls13 ` labels.
- `Suite` for the three TLS 1.3 suites (SHA-256, SHA-384, ChaCha20), a running
  `Transcript`, and `Schedule`: early, handshake and master stages, in order,
  with the handshake, application, exporter and resumption secrets;
  `TrafficKeys`, `FinishedKey`, `FinishedVerifyData`, `NextTrafficSecret`,
  `ResumptionPSK`.
- `KeyLog` in the SSLKEYLOGFILE format, created owner-only, safe to share
  between connections, a no-op when nil.
- `tls13`: the first flight now derives and logs the handshake traffic
  secrets on both sides; the server offers all three suites.
- `internal/rfc8448`: RFC 8448's handshake as data, copied from the RFC by
  `extract.py`; `testdata/rfc5869` the same for HKDF.
- `envelope schedule` replays RFC 8448 through the code, 19 values;
  `envelope keyx` shows the handshake secrets; `keyx -keylog` writes them.

Checked:

- RFC 5869's seven vectors; `crypto/hkdf` on random and boundary inputs for
  SHA-256 and SHA-384;
- RFC 8448: every secret, key, IV, Finished MAC and transcript hash, the HKDF
  info bytes, and its ClientHello and ServerHello through the earlier levels'
  parsers and negotiation;
- Go's TLS client: its handshake secrets equal ours for x25519, P-256,
  AES-256-GCM/SHA-384 and ChaCha20-Poly1305;
- OpenSSL 4.1: its server handshake secret appears in our key log for all
  three suites (`scripts/keyx.sh`);
- every byte of both hellos changes every secret; out-of-order schedule calls
  are refused;
- two fuzzers; 28 planted bugs, all caught;
- finding: `crypto/hkdf.Expand` in Go 1.27.4 panics on a negative length
  instead of returning an error.

## Record protection

Built:

- `record.Protector`: seals and opens records under a traffic key. Nonce is the
  IV XOR the 64-bit record count; the record header is the authenticated data;
  content, real type and padding go inside; a failed record means the connection
  must close. `Writer.Protect` and `PadBlock` (padding to a block size),
  `ProtectedReader` (records come back opened, with their inner type), and
  `MessageReader` now reads from either kind of reader. Limits: 2^14 content,
  2^14 + 256 encrypted, 239 bytes of padding after full content, and the
  suite's record limit per key (AES-GCM about 2^24.5, ChaCha none).
- `aead`: the cipher of a suite from a traffic key (AES-GCM from the standard
  library) and the record limit.
- `chacha20poly1305`: RFC 8439 written out, because the standard library has no
  ChaCha20-Poly1305 (constant-time style, unaudited).
- `tls13.ProtectorFor` and `HandshakeKeys.Protectors`.
- `envelope decrypt -keylog keys.log c.bin s.bin`: decrypts a captured TLS 1.3
  connection, follows the change to application keys and KeyUpdate, and checks
  each Finished against the transcript.
- `internal/rfc8439`: RFC 8439's vectors as data, extracted from its text.

Checked:

- RFC 8448: all 7 encrypted records sealed byte for byte and opened;
- three real OpenSSL 4.1 conversations (AES-128-GCM, AES-256-GCM,
  ChaCha20-Poly1305): every record decrypts and both Finished messages
  verify; a live Go-to-Go conversation; wrong keys, damaged and truncated
  captures, a changed transcript, a KeyUpdate;
- ChaCha20-Poly1305: RFC 8439 vectors (11 Poly1305, 5 blocks, 3 encryptions,
  3 key generations, the AEAD and decryption examples), 60 + 60 random cases
  against OpenSSL 4.1, 3000 random cases against a big-integer Poly1305, every
  bit of a sealed message authenticated;
- every bit of a protected record, header included, is authenticated; order,
  replay and loss are refused;
- four fuzzers; 31 planted bugs, all caught (two needed new tests);
- finding: the standard library has no public ChaCha20-Poly1305 (the design
  said it had; corrected).

## Server, end to end

Built:

- `certs/`: a test CA and server certificates for ECDSA P-256, ECDSA P-384,
  Ed25519 and RSA-2048 keys, PEM files with owner-only private keys, loading
  that checks the key belongs to the certificate.
- `handshake/`: EncryptedExtensions (with the selected protocol), Certificate,
  CertificateVerify and Finished, encoded and decoded.
- `tls13/`: the content CertificateVerify signs, signing and verifying for every
  scheme above plus P-521 and RSA-PSS with SHA-384 and SHA-512; the choice of
  scheme from the client's list; ALPN selection; the server flight, the
  change of keys, and the check of the client's Finished; `Conn`, a `net.Conn`
  that runs the handshake on first use, carries application data, ends on
  close_notify and logs all four traffic secrets; `Listen`.
- `envelope ca` and `envelope serve` (HTTP/1.1 through `net/http`: a page, a
  download of any size, an echo), and `scripts/serve.sh`.

Checked:

- RFC 8448: given its ClientHello and the server's random, key and extensions,
  the server writes the ServerHello record and the 679-byte flight byte for byte,
  accepts the client Finished and reads the client's data; its RSA signature
  verifies against the content built here;
- an independent client in the tests, and Go's TLS client, for every key kind,
  suite and group; Go's client refused for an unknown CA, a wrong name, TLS 1.2
  only and an unsupported protocol;
- OpenSSL 4.1 derives the four secrets the server logs, for five combinations;
  curl gets a page, 8 MB down and 4 MB up;
- `net/http` over the connection, 24 clients at once under the race detector;
- ten fault cases on the client's flight and ten after it, each with the alert
  the RFC names;
- two fuzzers; 17 planted bugs, all caught;
- finding: replaying RFC 8448 byte for byte needed `key_share` before
  `supported_versions` in the ServerHello, and no compatibility record for a
  client with no session id.

## Client, end to end

Built:

- `certs/verify.go`: certificate chains checked by hand: path building,
  validity, issuer and subject, signatures, who may sign, path length, extended
  key usage, critical extensions, names from the subject alternative names, SHA-1
  and MD5 refused, name constraints refused, work bounded. `SystemRoots`.
- `handshake/`: CertificateRequest.
- `tls13/`: `ClientConn`, the client handshake with every check on the server's
  flight, mutual TLS in both directions (`ClientAuth`, `ClientRoots`, `Identity`),
  `CertificateError` carrying the alert, tickets read and dropped, `CloseWrite`.
- `envelope get` (verbose report of the suite, the chain and what was checked),
  `envelope ca -client`, `envelope serve -clientca -clientauth`,
  `scripts/get.sh`.

Checked:

- RFC 8448: the client writes the RFC's ClientHello, Finished and data records
  byte for byte;
- 5000 random chains with random faults agree with `x509.Verify` on accept and
  refuse, and each fault alone is checked;
- the client against our server, Go's server and OpenSSL's `s_server` for every
  key kind, suite and group, in mutual TLS too, with the key logs compared;
- 24 scripted misbehaving servers, a fuzzer, 19 planted bugs, all caught;
- real sites (opt in): example.com, cloudflare.com, github.com, google.com,
  wikipedia.org, mozilla.org, chains verified by hand against the system roots;
- findings: `CheckSignature` still verifies SHA-1 (a test signed a link with it);
  a chain search without a bound takes factorial time on certificates that sign
  each other; x509 checks critical extensions on the trusted end of the path; Go's
  client sends `bad_certificate` where curl sends `unknown_ca`; badssl.com's
  broken-certificate hosts only speak TLS 1.2.

## Attack lab

Built:

- `attack/`: a relay between a client and a server that can change, drop,
  repeat, reorder and invent records; fourteen scenarios on live connections:
  `bit-flip`, `replay`, `reorder`, `drop`, `truncate`, `transcript-binding`,
  `downgrade`, `wrong-name`, `stolen-certificate`, `skipped-messages`,
  `change-cipher-spec`, `record-overflow`, `stolen-key`, `rogue-root`.
- `envelope attack [name|all]`: runs them and prints each step, the verdict and
  why.
- `scripts/fuzz.sh`: every fuzz target in the module, found from the source.
- `record`, `tls13`: at most five dummy change_cipher_spec records and sixteen
  records without data in a row.

Checked:

- twelve scenarios are stopped, one is partly (forward secrecy holds,
  impersonation with a stolen key does not) and one is not stopped by TLS (a
  rogue root); the set runs repeatedly under the race detector;
- sixteen fuzz targets, 8 seconds each, no failure;
- ten planted bugs against the lab, all caught; one needed a new test;
- findings: a reader dropped dummy change_cipher_spec records without limit, and
  `Read` skipped records with no data without limit; `CheckSignature` verifies
  SHA-1 (earlier part); the reviewer's three notes on `envelope get` (redirects to
  http, an open redirect on the demo server) were real.

## Robustness

Built:

- HelloRetryRequest from both sides: the server asks for another group and checks
  the second ClientHello; the client checks the request, answers it and echoes a
  cookie; `Transcript.ReplaceWithMessageHash`; one dummy record per side.
- KeyUpdate: read and write, answered on request, before the cipher's record limit,
  after `KeyUpdateAfter` records, or on request with `Conn.KeyUpdate`; later secrets
  in the key log.
- `HandshakeTimeout` that never replaces a caller's deadline; a reader that resumes
  after a timeout, and a `Read` that survives one; writes that end at a write
  timeout and at a fatal alert.
- `internal/rfc8448`: the HelloRetryRequest trace of the RFC.

Checked:

- RFC 8448's retry: the P-256 secret, the transcript hash and the handshake traffic
  secrets, on both code paths; its second ClientHello and its request accepted;
- Go's and OpenSSL's clients and servers through a retry and through key updates,
  with key logs equal; 200 round trips with updates every few records for every suite;
- 22 bad retry messages and 7 bad KeyUpdates, a property test of the resumable
  reader, timeouts in the middle of a header and a body;
- 27 planted bugs, all caught; four needed new tests;
- findings: a server's second ServerHello keeping the request's suite cannot be
  reached from its own code; the first reader lost bytes at a timeout; OpenSSL's
  `s_client` only reads its `K` and `k` command lines when its input arrives slowly
  and `-quiet` is off; badssl.com's hosts only speak TLS 1.2.

## Post-quantum hybrid

Built:

- `tls13/kex.go`: one interface for what a group does on each side, over curves and
  the two hybrids `X25519MLKEM768` and `SecP256r1MLKEM768` (`crypto/mlkem` for the
  ML-KEM half, the halves in the order each group has).
- The client sends a hybrid share and an x25519 share by default (`Shares` says
  how many), asks for a hybrid through a HelloRetryRequest when it has to; the
  server prefers the hybrids.
- `-groups` on `envelope serve` and `envelope keyx` takes `x25519mlkem768` and
  `p256mlkem768`.

Checked:

- Go's TLS client and server and OpenSSL 4.1's `s_client` and `s_server` for both
  hybrids, equal key logs in every case;
- our client and server for both groups, every suite, with and without a retry;
- shares that are refused, a tampered ciphertext, a fuzzer on the server's answer;
- real sites: example.com, cloudflare.com, google.com and wikipedia.org negotiate
  X25519MLKEM768 with this client; github.com does not have it;
- nine planted bugs, all caught; the two orderings are caught only by Go and OpenSSL,
  since our two ends agree with each other either way;
- finding: a hybrid ClientHello is about 1.5 KB, and the macOS curl captured in an
  earlier part offers no hybrid at all.

## Resumption

Built:

- `tls13/ticket.go`: the server's session ticket, sealed with AES-256-GCM under a
  key that is named in the ticket, so rotation keeps old tickets good until their key
  is dropped; the state inside is read strictly.
- `tls13/session.go`: the client's `Session` and a `SessionCache` (an in-memory one
  hands each ticket out once).
- Server: NewSessionTicket after the handshake, `psk_dhe_ke` only (a fresh key
  exchange is still mixed in, so forward secrecy stays), a resumed flight of
  EncryptedExtensions and Finished with no certificate, a client's certificate carried
  in the ticket for mutual TLS.
- Client: `psk_key_exchange_modes` and `pre_shared_key` with the binder, again after
  a HelloRetryRequest with its own binder (dropped if the request chose another hash),
  the resumed flow, tickets kept in the cache.
- `ConnectionState` says whether the handshake was resumed and what it cost: bytes
  in and out, and time.
- `envelope resume URL` connects several times and prints the cost of each handshake;
  `envelope serve` hands out tickets (`-tickets=false`, `-ticketlife`).

Checked:

- RFC 8448's resumed handshake: our server answers its ClientHello with its
  ServerHello and flight byte for byte, our client writes its ClientHello byte for
  byte, binder included, and both reach its handshake secrets;
- Go's client and server and OpenSSL's `s_client` and `s_server` resume with ours,
  with equal key logs on the resumed connection;
- cloudflare.com, google.com, wikipedia.org and example.com resume with this client,
  and send 66 to 76 percent fewer bytes; github.com did not resume;
- every reason for a server to say no leads to a full handshake and no error; a wrong
  binder ends with decrypt_error; a ticket without the modes extension is refused;
- every byte of a ticket changed in turn, fuzzers on the ticket and its contents;
- 26 planted bugs, all caught; ten of them needed new tests (the suite the client
  offers, the modes, the hash after a retry, the lifetime cap, a ticket too big to keep).
- findings: `s_server` serves one connection at a time and waits for the client's
  close_notify before the next, so a client that does not close hangs the second
  connection; a resumed handshake is faster in bytes and in CPU but not in round trips.

## Termination in front of a backend

Built:

- `envelope proxy`: TLS 1.3 from the client, then plain HTTP or a second TLS
  connection (our own client, checked against `-roots`) to the backend; `net/http`
  does the HTTP and the reverse proxying.
- Headers about the connection (`X-Forwarded-For`, `-Proto`, `-Host`, `X-Envelope-Tls`,
  `X-Envelope-Sni`, the verified client certificate), and removal of every such header
  a client sends, since a backend that trusts them would believe the client.
- `-inspect` prints requests as the proxy sees them; `-waf` refuses five families of
  attack signatures after decoding, which is only possible because TLS ended here.
- `envelope backend`, a plain-HTTP server that prints what it receives;
  `scripts/proxy.sh` puts a tap, the proxy and the backend in a row.

Checked:

- a tap on the client side saw ciphertext only; the proxy and the backend saw the
  password; spoofed forwarding and identity headers never reached the backend;
- 14 requests through the signatures, encodings included; limits, streaming, a dead
  backend (502), an HTTPS backend trusted and not, client certificates also on a
  resumed connection;
- 12 planted bugs, all caught.

## Performance numbers

Built:

- benchmarks for full and resumed handshakes (each key kind, with and without the
  hybrid) and for bulk data (each suite), against `crypto/tls` through the same
  in-memory connection, with a CPU-time column; benchmarks for ChaCha20 and
  Poly1305 on their own;
- `internal/gotlsserver`, a `crypto/tls` server, and `scripts/bench.sh`, which loads
  `envelope serve`, it and OpenSSL's `s_server` alike.

Found and fixed, from profiles and `-gcflags=-m`:

- the record layer allocated five times and copied the record four times for every
  16 KiB: one buffer per record, sealed and opened in place, a reusable read buffer for
  connections; the nonce and header scratch kept in the protector, because arrays passed
  to an interface method escape; `errors.As` skipped when there is no error. AES-GCM
  bulk goes from 2200 to 3400 MB/s on writes and from 2400 to 3500 on reads, level with
  `crypto/tls`, with no allocation per record;
- ChaCha20 with its state in registers (234 to 393 MB/s) and Poly1305 in 64-bit limbs
  (967 to 1298 MB/s), the second checked against the old version on 300 000 messages.

Measured:

- handshakes are level with `crypto/tls` (546 against 555 µs for ECDSA with X25519),
  and none of the cost is Envelope's own code: four X25519 multiplications and two
  signature checks are 43 percent; the hybrid adds 240 µs; resuming saves 24 percent
  of the CPU;
- against real load, `envelope serve` and `crypto/tls` handle 5500 to 7200 new
  handshakes a second and about 1900 MB/s over four connections; OpenSSL's `s_server`
  serves one connection at a time.
