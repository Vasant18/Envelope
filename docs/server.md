# The server, end to end

The key exchange stopped after the ServerHello: the server had a secret and
nothing to prove with it. This part finishes the server's side. It sends a
certificate, proves it holds the key to it, proves it saw the same handshake
the client did, and then carries application data. At the end

```
envelope ca -dir certs
envelope serve -cert certs/server.pem -key certs/server.key
curl --cacert certs/ca.pem https://localhost:17706/
```

prints a page from a server whose every TLS byte is this project's code.

## 1. What follows the ServerHello

The ServerHello is the last plaintext message. Both sides can now compute the
handshake traffic secrets, and the server's next four messages are encrypted
under its own:

| Message | What it says |
|---|---|
| EncryptedExtensions | answers to ClientHello extensions that are not needed for the keys: the chosen ALPN protocol, anything else the server wants to say |
| Certificate | the chain, leaf first |
| CertificateVerify | a signature, made with the leaf's key, over the handshake so far |
| Finished | a MAC over the handshake so far, made with a key only the two ends can compute |

RFC 8448 prints a real server's flight. Its four messages are 40, 445, 136 and
36 bytes. They go out together in one record: the header `17 03 03 02 a2`, then 674
bytes, which are the 657 bytes of messages, the real content type and a 16-byte
tag. 679 bytes on the wire. The server here also packs all four into one record (`MessageWriter`
joins what fits), and the replay test below shows it writing those same 679
bytes.

The keys change twice, and the order matters:

| Moment | The server writes under | The server reads under |
|---|---|---|
| ServerHello sent | nothing yet (plaintext) | plaintext |
| flight written | the server handshake traffic secret | the client handshake traffic secret |
| server Finished sent | the server application traffic secret, from the transcript through that Finished | the client handshake traffic secret |
| client Finished accepted | the same | the client application traffic secret |

A server may send application data right after its own Finished, before it
has heard from the client. This one waits, so that it never sends anything to
a client it has not authenticated the handshake with.

## 2. EncryptedExtensions

The ServerHello has to be plaintext, so it carries only what the keys need.
Everything else about the connection moves here, where it is encrypted and
covered by the Finished. The only one the server sets itself is
`application_layer_protocol_negotiation`: it picks the first protocol in its
own preference list that the client offered. A client that offers protocols
and shares none with the server is refused with `no_application_protocol`
(alert 120); a client that offers none gets no selection, and so does any
client of a server that has no list.

Whether to answer is decided while negotiating, before the ServerHello, so the
refusal is a plain alert and no key has been derived for a client that cannot be
served. `ExtraExtensions` lets a caller add extensions of its own: the RFC 8448
server echoes three, which is how the replay below can match it.

## 3. Certificate

```
00                      certificate_request_context: empty from a server
00 01 b5                list length (3 bytes)
  00 01 b0              certificate length (3 bytes): 432
  30 82 01 ac ...       the certificate, DER
  00 00                 extensions of this certificate: none
```

Three-byte lengths, because a certificate can be longer than 65535 bytes.
Each certificate has its own extension list (OCSP responses and signed
certificate timestamps travel there); the server sends none. The chain is the
leaf and any intermediates; the root is left out, since the client has it or
does not trust it anyway.

`certs` makes what the server presents: a CA (ECDSA P-256, ten years) and
server certificates it signs, for DNS names and IP addresses, with an
ECDSA P-256, ECDSA P-384, Ed25519 or RSA-2048 key. `envelope ca` writes them
as PEM; the private keys are created readable by their owner only. `ca.key` is
the key to the whole arrangement: a client that trusts `ca.pem` trusts anything
signed by it.

## 4. CertificateVerify

A certificate is public. Anyone can send someone else's. What proves the sender
is the owner is a signature made with the private key, over something that
only exists in this connection: the hash of the handshake so far.

```
signed content = 64 bytes of 0x20
              || "TLS 1.3, server CertificateVerify"
              || 0x00
              || Transcript-Hash(ClientHello ... Certificate)
```

The transcript hash includes both key shares, so the signature cannot be lifted
from another handshake. The 64 spaces and the context string make the content
something no other protocol signs, and the client's CertificateVerify uses
`client` in the string, so a signature made for one side is not valid for the
other. The crypto lab's authenticated man-in-the-middle shows what the
signature stops: Mallory can relay everything, but not sign it.

Which signature depends on the key, and on what the client says it can check
in `signature_algorithms`. The server walks the client's list in the client's
order and takes the first scheme its key can make:

| Key | Scheme |
|---|---|
| ECDSA P-256, P-384, P-521 | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, each only with its own curve |
| Ed25519 | `ed25519`, which hashes inside the algorithm |
| RSA | `rsa_pss_rsae_sha256`, `..._sha384`, `..._sha512` |

RSA PKCS #1 v1.5 signatures are not in the list: TLS 1.3 does not allow them
for handshake signatures. ECDSA signatures are carried as DER, the way
`crypto/ecdsa` gives them, and PSS uses a salt as long as the hash. A client
that sends no `signature_algorithms` gets `missing_extension`; one that lists
nothing the key can make gets `handshake_failure`, both before the ServerHello.

The content is checked against the one real signature available. RFC 8448's
server signs with an RSA key, and the same trace prints its certificate. The
signed content built here verifies against that signature with that
certificate's key. With `client` in the context string, or with the transcript
missing one message, it does not.

## 5. Finished

```
verify_data = HMAC(finished_key, Transcript-Hash(ClientHello ... CertificateVerify))
finished_key = HKDF-Expand-Label(server_handshake_traffic_secret, "finished", "", Hash.length)
```

Where CertificateVerify proves possession of a key, Finished proves that both
ends saw the same messages. It covers every handshake message before it,
including the ClientHello, which went out in the clear: a middlebox that
changed the offered cipher suites would make the two transcripts differ, and
so would the Finished.

The client's Finished is checked the same way, with the client's key and the
transcript through the server's Finished. The comparison is `hmac.Equal`, in
constant time. A different MAC is `decrypt_error`; a Finished of the wrong
length is `decode_error`.

## 6. Reading the client's last flight

The server reads under the client's handshake keys until it has the Finished.
What it accepts and what it refuses there:

- a dummy `change_cipher_spec` in plaintext first, which a client in
  compatibility mode sends: skipped;
- the Finished split across records, even a byte at a time: accepted, a message
  may be fragmented;
- any other message where the Finished is due, or a message after the Finished
  in the same record, or application data first: `unexpected_message`;
- a record under any other key, or a plaintext one where a protected one is
  due: `bad_record_mac` or `unexpected_message`;
- a client that leaves, or sends its own alert: the error says so, and a
  client's alert is not answered with an alert.

The server's alert, if one is due after its Finished, goes out under its
application key, which is what it switched to. A client that has derived the
application keys reads it.

The compatibility `change_cipher_spec` that the server sends after its own
ServerHello is sent only to a client that sent a session id. That is the
compatibility mode the RFC describes: a client that sent none is not asking for
the TLS 1.2 shape, so no dummy record is written. RFC 8448's client sends none,
and its trace has none.

## 7. The connection

`tls13.Server(conn, config)` returns a `Conn` that is a `net.Conn`. The
handshake runs on the first `Read` or `Write`, so accepting costs nothing and a
slow client holds up only its own connection; deadlines set on the underlying
connection bound it. After that:

- `Read` returns application data, a record at a time, across calls of any size;
  a record with no content is skipped.
- `Write` splits at 16384 bytes, one record each, and two goroutines writing
  never share a record.
- A `close_notify` from the peer ends the stream with `io.EOF`. A connection
  that ends without one is `io.ErrUnexpectedEOF`, so a stream cut short by an
  attacker is never taken for a complete one.
- `Close` sends `close_notify` and closes. It does not wait for the peer's.
- A fault, a record that does not authenticate, one of the wrong type, one that
  is too large, is answered with its alert and ends the connection for good: the
  next `Read` fails too.
- `ConnectionState` reports the suite, group, signature scheme, server name
  and protocol that were negotiated.

Not handled yet: a KeyUpdate or a ticket from the peer ends the connection with
`unexpected_message`, a client that offers no group the server has a share for
gets `handshake_failure` instead of a HelloRetryRequest, and the server asks for
no client certificate. They belong to the later parts on robustness,
resumption and mutual TLS.

`ServerConfig.KeyLog` now gets four lines per connection, both handshake
secrets and both application secrets, which is what `envelope decrypt` and
Wireshark need to read a capture of a whole conversation.

## 8. Try it

```
go run ./cmd/envelope ca -dir /tmp/certs
go run ./cmd/envelope serve -cert /tmp/certs/server.pem -key /tmp/certs/server.key \
    -keylog /tmp/certs/keys.log
```

and in another terminal

```
curl --cacert /tmp/certs/ca.pem https://localhost:17706/
curl --cacert /tmp/certs/ca.pem -o /dev/null -w '%{size_download}\n' 'https://localhost:17706/big?n=8000000'
printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
  openssl s_client -quiet -connect 127.0.0.1:17706 -CAfile /tmp/certs/ca.pem -servername localhost
```

The server prints one line per connection, such as

```
127.0.0.1:49629  TLS 1.3  TLS_AES_128_GCM_SHA256 (0x1301)  x25519 (0x001d)  ecdsa_secp256r1_sha256 (0x0403)  server_name="localhost"  alpn="http/1.1"
```

or why the handshake failed (`peer sent fatal alert unknown_ca` for curl
without the CA, `the client offers TLS 1.2 or older` for a TLS 1.2 client).
`-suites`, `-groups` and `-padblock` change what it offers. Without `--cacert`
curl refuses the page, as it should.

### Reading a conversation back

The key log has all four secrets, so the record tap and `envelope decrypt`
from the earlier parts read the server's own conversations. With the server on
17706 and the tap in front of it:

```
envelope tap -target 127.0.0.1:17706 -save /tmp/cap
curl --cacert certs/ca.pem https://localhost:17701/
envelope decrypt -keylog keys.log /tmp/cap-1-c2s.bin /tmp/cap-1-s2c.bin
```

```
server → client
  #1    127 bytes  plaintext         ServerHello (118 bytes): TLS_AES_128_GCM_SHA256 (0x1301), key share x25519 (0x001d)
  #2      6 bytes  plaintext         change_cipher_spec: switch to encrypted records
  #3    603 bytes  handshake keys #0   EncryptedExtensions (17 bytes): application_layer_protocol_negotiation (0x0010)
                   handshake keys #0   Certificate (441 bytes): 1 certificate(s): 432 bytes
                   handshake keys #0   CertificateVerify (75 bytes): ecdsa_secp256r1_sha256 (0x0403), ...
                   handshake keys #0   Finished (32 bytes)  ✓ verify_data matches the transcript
  #4    691 bytes  application keys #0   application_data, 669 bytes: "HTTP/1.1 200 OK\r\n..."
  #5     24 bytes  application keys #1   alert: warning close_notify
```

All four messages share one record, as in RFC 8448, and the Finished the
server computed is the one `decrypt` recomputes from the capture.

## 9. How it is checked

- **RFC 8448, byte for byte.** Given the RFC's ClientHello, the RFC server's
  random and key, and its extensions, the server writes the RFC's ServerHello
  record (95 bytes) and its encrypted flight record (679 bytes) exactly, then
  accepts the RFC's client Finished and reads the RFC's client application data.
  The one thing not recomputed is the RSA signature, whose key the RFC does not
  print: the test hands the server a signer that returns the RFC's bytes, and
  checks it was asked to sign the digest of the right content with
  PSS and SHA-256. The key log has all four of the RFC's traffic secrets.
  Getting the same bytes needed two details the earlier tests had not
  pinned: the ServerHello lists `key_share` before `supported_versions`, and no
  compatibility record is written for a client with no session id.
- **An independent client in the tests**, for every key kind, cipher suite and
  group (24 handshakes): it parses every message of the flight, verifies the
  chain against the CA and the name, checks the signature and the Finished,
  derives the application keys, and exchanges data in both directions.
- **Go's `crypto/tls` client**, for the same 24 combinations, with the
  certificate verified: a completed handshake means an independent
  implementation accepted the Certificate, the signature and the Finished. It is
  refused when it should be: an unknown CA, a name the certificate lacks, TLS 1.2
  only, a protocol the server does not speak.
- **`net/http`** on top of the connection: a page, a 1 MiB download, a 2 MiB
  upload; 24 clients at once with the race detector on.
- **OpenSSL 4.1** (`s_client`): the key log it writes holds the four secrets
  the server logged, for five combinations of key, suite and group
  (`scripts/serve.sh` repeats this against the built binary). A line in both
  logs means both ran the same key exchange and the same transcript through
  the same schedule.
- **curl**: a page, an 8 MB download and a 4 MB upload that comes back identical,
  and a refusal when the CA is not trusted.
- Faults: a Finished that does not match, of the wrong length, of the wrong type,
  early application data, one under the wrong key, a plaintext one, an empty
  record, an oversized record; records that are tampered with, replayed,
  reordered, or under the old key; close_notify, a cut stream, a peer alert.
  Each is the alert the RFC names, and the connection does not continue.
- A fuzzer feeds the server anything that can follow a valid ClientHello: it
  always ends in an error, never a panic or a hang. A second fuzzer checks that
  the encoders and decoders of the four messages agree on whatever parses.
- Planted bugs: 17 deliberate mistakes, one at a time, a Finished compared
  with `if false`, the Certificate left out of the transcript, the context
  string with `client`, the server key where the client key belongs, the write
  keys never switched, a stream cut short reported as a clean end, and so on.
  All 17 fail the tests.

One difference between implementations showed up in the logs: when it does not
trust the CA, Go's client sends `bad_certificate`, where curl sends
`unknown_ca`. Both are fatal; the server reports whichever it receives.
