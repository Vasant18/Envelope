# Resumption

A full handshake is expensive for what it proves. The server sends a certificate
chain (two to five kilobytes), signs the transcript, and the client checks the
chain and the signature. If the same client comes back ten minutes later, all
of that is repeated to establish a fact both sides already know.

Resumption skips it. At the end of a handshake the server hands the client a
**session ticket**; later the client shows it, and both sides derive fresh keys
from a secret that the first handshake left behind. No certificate is sent and
no signature is made or checked.

```
envelope resume https://www.cloudflare.com/
#    kind      suite / key exchange                  bytes in  bytes out       time
1    full      AES_128_GCM_SHA256 / X25519MLKEM768        3935       1499    25.18ms
2    resumed   AES_128_GCM_SHA256 / X25519MLKEM768        1306       1738    26.92ms
3    resumed   AES_128_GCM_SHA256 / X25519MLKEM768        1306       1738    21.46ms
```

## 1. The ticket

The server keeps no list of sessions. It puts everything it will need into the
ticket, seals it with a key only it holds (AES-256-GCM), and gives it to the
client to store. When the client returns the ticket the server opens it. A server
with a million clients stores nothing per client, and any server of a fleet that
shares the key can resume the session.

What is inside (`tls13/ticket.go`): the PSK of this ticket, the cipher suite, when
it was made, the server name and the application protocol of the session, and
the certificates of a client that authenticated. The ticket starts with a version
byte and an eight-byte key name, which are also authenticated, so a ticket made
under one key is recognised as such and never tried under another.

**Rotation.** The first key in `ServerConfig.TicketKeys` seals; all of them open.
Put a new key first and the old one second, and tickets already out stay good
until the old key is dropped. A ticket whose key is gone is not an error: the
client gets a full handshake.

## 2. Where the PSK comes from

After the client's Finished, both sides hold the transcript of the whole handshake
and compute the **resumption master secret** from it (the key schedule's last
derivation). The server picks a ticket nonce, and the PSK of that ticket is
`HKDF-Expand-Label(resumption_master, "resumption", nonce, hash length)`. Different
tickets of one session have different nonces and so different PSKs. The client
derives the same PSK from the nonce in the NewSessionTicket message; the server
puts its copy in the ticket.

The ticket message also carries a lifetime (the client may keep it at most seven
days, whatever the server says), and `ticket_age_add`, a random number the client
adds to the age it reports so that the age on the wire does not identify the
connection.

## 3. The resumed handshake

The client adds two extensions to its ClientHello: `psk_key_exchange_modes` and
`pre_shared_key` with the ticket as the identity. The only mode this code does is
`psk_dhe_ke`: the PSK **and** a fresh ECDHE (or hybrid) exchange both go into the key
schedule. So a resumed connection still has forward secrecy: stealing the ticket
key later reveals the PSK, but not the ephemeral secret, so traffic recorded earlier
stays unreadable. The mode that uses the PSK alone is not implemented.

If the server accepts, its ServerHello carries `pre_shared_key` with the index of
the identity it chose, then the handshake is cut short:

```
ClientHello  + key_share + psk_key_exchange_modes + pre_shared_key
                                         ServerHello  + key_share + pre_shared_key
                                {EncryptedExtensions}
                                {Finished}
{Finished}
[application data]
```

No CertificateRequest, no Certificate, no CertificateVerify: the proof that the
server is the server is that it knew the PSK, and the Finished covers the transcript.
The client reports the certificates of the session it resumed, and
`ConnectionState.Resumed` is true.

## 4. The binder

`pre_shared_key` must be the last extension, because the **binder** after it is a
MAC (a Finished-style HMAC) over the ClientHello up to the binder list, keyed from
the PSK. It proves the client holds the PSK and ties the PSK to this exact hello.
Without it, anyone who had seen a ticket could present it and make the server resume
with a client that does not hold the secret.

Computing it takes a small dance, in `withBinder`: marshal the hello with zero
bytes where the binder goes, hash the message cut off before the binder list, MAC
that, write the result in. The message's length field is the full one, binders
included. RFC 8448 publishes a resumed handshake, and the test reproduces its
ClientHello **byte for byte**, binder included, from the PSK in the RFC.

A wrong binder is not a reason to fall back: the server ends the handshake with
`decrypt_error`.

After a HelloRetryRequest the second ClientHello has its own binder, computed over
the transcript in which the first hello is replaced by its hash, then the request,
then the second hello up to its binders. The ticket is offered again only if the
hash of the cipher suite the server chose is the one the PSK was made for.

## 5. What makes a server say no

None of these is an error. The server answers with a full handshake, and the client
is told only by the ServerHello having no `pre_shared_key`:

- the ticket does not open (another key, a changed byte, not a ticket at all);
- it is older than the lifetime, or from the future;
- the cipher suite is no longer offered by the client or no longer allowed by the
  server;
- the server name or the application protocol is not the one of the session;
- the server requires a client certificate and the session has none;
- the client's modes do not include `psk_dhe_ke`.

One is an error: `pre_shared_key` with no `psk_key_exchange_modes` at all is refused
with `missing_extension`, as the RFC says.

## 6. What a resumed session checks again

The handshake has no Certificate message, so the certificates come from the
session, and both sides check them again, offline, before they rely on them:

- the **client** verifies the chain the session remembers against its own roots, the
  server name and the time now, before it offers the ticket. A cache shared with a
  client that did not verify (`-k`), a config with other roots, a name the
  certificate does not cover, a certificate that has run out since: none of those
  offers the ticket, and the handshake is a full one. Without this, a ticket from a
  server nobody checked would carry a verifying client to the same server;
- the **server** does the same with the client certificates in a ticket against its
  current `ClientRoots`: a CA taken out of the list, or a certificate that has
  expired, ends the session's standing and the client is asked for a certificate
  again. A server that no longer asks for client certificates reports none.

What is not re-checked is revocation: nothing here asks whether a certificate has
been withdrawn since, so the ticket's lifetime (hours to a day, not the week the RFC
allows) is the bound.

A client's identity is kept in the ticket: a server that asks for a client
certificate and resumes a session reports the certificate of the first handshake
and does not ask again.

There is no 0-RTT data in this code. Sending application data with the first flight
is faster still, but it can be replayed by anyone who records it, and making that
safe is the application's problem. A ticket, in this code, is single-use on the
client: the cache hands it out once, and each connection leaves a fresh one.

## 7. What it saves, measured

`envelope resume` connects several times with one session cache and prints what
each handshake cost: bytes read and written from the first byte to the last of the
handshake, and the time.

| Server | Full: bytes in | Resumed: bytes in | Saved |
|---|---|---|---|
| `envelope serve` (a P-256 certificate, one hop) | 1809 | 1306 | 27% |
| cloudflare.com | 3935 | 1306 | 66% |
| google.com | 5169 | 1306 | 74% |
| en.wikipedia.org | 5589 | 1332 | 76% |
| example.com | 5071 | 1306 | 74% |

The resumed handshake is about 1.3 kilobytes whoever the server is, since what is
left is the ServerHello (with its 1120-byte hybrid share), the EncryptedExtensions
and a Finished. The client sends *more* when resuming (its hello now carries the
ticket, about 150 bytes).

It is not faster on the wire: a resumed handshake is still one round trip, and the
times above are dominated by it. What goes is the server's signature, the chain
transfer and the client's chain and signature checks. Where bytes are expensive, or a
server handles thousands of handshakes a second, that is the saving. GitHub's
server did not resume with this client (it accepted the connection, not the ticket).

## 8. How it was checked

- RFC 8448's resumed handshake, from the server side (ServerHello and flight records
  byte for byte, the key log), and from the client side (the ClientHello with its
  binder byte for byte, the handshake secrets).
- Our client and server with each cipher suite, through a HelloRetryRequest,
  with mutual TLS, and with every reason in section 5.
- Go's client resumes with our server's tickets and Go's server with ours; with
  OpenSSL, `s_client -sess_out/-sess_in` against our server and our client against
  `s_server`. In all, the key logs of the resumed connections are equal.
- Real servers: Cloudflare, Google, Wikipedia and example.com resume with this client.
- Fuzzers on the ticket and the state in it; every byte of a ticket changed in turn
  fails to open.
- Planted bugs (a binder not checked, an age not checked, the name not compared, a
  ticket handed out twice, ...), each caught by a test.

Run it: `scripts/resume.sh`, or `envelope serve` in one terminal and
`envelope resume -roots certs/ca.pem https://localhost:17706/` in another.
