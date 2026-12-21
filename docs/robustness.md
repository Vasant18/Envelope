# Robustness: retries, key updates, timeouts, alerts

The earlier parts built a handshake that works when both ends behave. This part
builds what a connection needs to last: a server that can ask a client to try
again, keys that are replaced as a connection ages, deadlines that mean what
they say, and alerts that end a connection exactly once.

## 1. HelloRetryRequest

A client guesses which key exchange group the server wants and sends one key
share for it. When the guess is wrong, the server cannot just refuse: it
supports a group the client listed, so a better answer exists. It sends a
`HelloRetryRequest`, which is shaped like a ServerHello (same message type) but
carries a fixed random, SHA-256 of the string "HelloRetryRequest", so a client can
tell them apart, and says which group it wants:

```
ClientHello      x25519 share           supported_groups: x25519, secp256r1
HelloRetryRequest  suite 0x1301, key_share: group secp256r1 (a bare group, no key)
[change_cipher_spec, for a client in compatibility mode]
ClientHello      secp256r1 share, everything else as before
ServerHello ...
```

The second ClientHello must be the first with the key share changed, and the
server checks it: the same random, session id, cipher suites and extensions, one
key share and for the requested group, nothing added, nothing dropped (padding
and a pre-shared key may change, and early data may go). A client that changes
anything else is trying something, and gets `illegal_parameter`. The server sends
at most one request; a second hello that still lacks the share is refused, not
answered with another.

A client checks the request too. It must select TLS 1.3 and a cipher suite the
client offered, echo the session id, carry only the extensions a request may
(`supported_versions`, `key_share`, `cookie`), ask for a group that the client
listed and did not already send, and change something, either the group or the
cookie. A cookie it sends back as it came. A second request, or a ServerHello
that changes the suite the request chose, is refused.

### The transcript

The one subtle part. The keys depend on a hash of everything said, and a retry
says the first ClientHello twice over, once as sent and once in the second
hello's shadow. RFC 8446 (section 4.4.1) fixes what goes in the hash: the first
ClientHello is *replaced* by a synthetic message of type 254, `message_hash`,
whose body is the hash of that ClientHello; then the request, the second
ClientHello and the ServerHello follow as usual.

```
Transcript = message_hash(Hash(ClientHello1)) || HelloRetryRequest || ClientHello2 || ServerHello
```

The reason is that a server can be stateless: it keeps only the hash of the first
hello (in its cookie, say) and never the hello itself. For this code it means the
transcript is rebuilt in the middle of a handshake: `Transcript.ReplaceWithMessageHash`.

RFC 8448 prints a handshake with a retry (section 5: the client's first share is
x25519, the server asks for P-256, and the request carries a 114-byte cookie). Its
key schedule is reproduced exactly on both sides' code paths: the P-256 shared
secret, the transcript hash, and the client and server handshake traffic secrets.
Its second ClientHello passes the server's check and its request is accepted by
the client. A transcript without the replacement gives different keys, which a
test shows. The RFC's server cannot be replayed byte for byte as the earlier
parts were, because its request carries a cookie and its extensions in an order
this server does not use, and a ServerHello after a different request has a
different transcript.

Go's and OpenSSL's clients and servers go through a retry with ours, both ways,
and their key logs hold the same handshake secrets, which they could not if the
two transcripts differed by a bit.

One more detail: only one dummy `change_cipher_spec` goes out on each side across
a whole handshake. A server sends its after the request, not again after the real
ServerHello; a client sends its before the second hello, not again before its
Finished. A test records what each end writes and compares the sequence of record
types.

## 2. KeyUpdate

A traffic key protects a limited number of records: about 2^24.5 for AES-GCM,
after which the chance of an attacker forging one stops being negligible. TLS 1.3
lets either end move to a new key at any time, without a handshake.

```
KeyUpdate (body: 0 = do not ask the peer to follow, 1 = please do)   sent under the old key
traffic_secret_N+1 = HKDF-Expand-Label(traffic_secret_N, "traffic upd", "", Hash.length)
```

The sender moves its write key after the message; the receiver moves its read key
when it reads it, and if the request was 1, answers with a KeyUpdate of its own
(request 0, so it does not start a loop). Each direction has its own key and
moves on its own. The count starts again from zero under a new key.

What the code does:

- A received KeyUpdate must be 1 byte with the value 0 or 1 (`decode_error`,
  `illegal_parameter`), and must be the last thing in its record: nothing may
  follow it under the old key (`unexpected_message`), not another message and not
  the start of one. It may arrive split across two records.
- The write key is replaced when the next record would take it past the cipher's
  limit, leaving room for the KeyUpdate itself (the cipher has no limit for
  ChaCha20-Poly1305 here), after `KeyUpdateAfter` records if the config sets it, or
  when the caller asks (`Conn.KeyUpdate`).
- Every later secret goes to the key log as `CLIENT_TRAFFIC_SECRET_N` or
  `SERVER_TRAFFIC_SECRET_N`, the labels Wireshark reads.
- A flood of KeyUpdates with nothing else is a flood of records with no data, and
  ends the connection after sixteen.

Tested against: the wire (the record after an update opens under the next key and
not the old one, and numbering restarts); our client and server replacing keys
every four and five records across 200 round trips for each suite, with both key
logs ending identical; Go's client, which follows our updates and answers the ones
we ask for; and OpenSSL's `s_client`, which asks for updates with `K` and `k` in
the middle of a conversation.

## 3. Timeouts

- **Handshake.** `HandshakeTimeout` bounds a handshake. It is implemented as a
  timer that sets the connection's deadline to the past *if time runs out*, so a
  deadline the caller set is never replaced, and a handshake that finishes in time
  leaves the connection's deadlines as they were. A client that says nothing and a
  server that says nothing both end in a timeout error.
- **Reads.** A deadline that passes during a `Read` is not the end of the
  connection. The first record reader lost whatever it had read of a record when
  the error came, which put the stream out of step; it now keeps the header and the
  body read so far, and the connection's `Read` returns the timeout without making
  it permanent. A property test cuts a stream into pieces of one to seven bytes
  with timeouts between them and gets the same records as a plain read, and a
  connection test times out in the middle of a header and of a body and carries on.
- **Writes.** A write that times out may have sent part of a record, so the stream
  is no longer in step: that one is permanent, as in `crypto/tls`.

## 4. Alerts and closing

- A fatal alert from the peer ends the connection: a later `Write` fails at once, it
  does not try the wire. So does a fatal alert of ours.
- `close_notify` ends the peer's direction only. After receiving one, a `Write` still
  goes through (the peer may be reading to the end) and `Close` sends ours.
- `user_canceled` is a closure like `close_notify`, as the RFC says it may be sent
  before it. Every other alert is fatal in TLS 1.3, whatever its level byte says.
- A stream that ends without `close_notify` is `io.ErrUnexpectedEOF` (the attack
  lab's truncation scenario).
- `CloseWrite` says `close_notify` and leaves reading open.

## 5. How it is checked

- RFC 8448's retry trace on both code paths, and its second ClientHello against the
  server's check.
- Go's TLS 1.3 client and server and OpenSSL's `s_client` and `s_server` through a
  retry in both directions, key logs equal; the same through key updates.
- Twenty-one bad requests and second hellos, each with the alert the RFC names;
  seven bad KeyUpdates.
- A property test of the resumable reader, and connection tests of timeouts in every
  part of a record.
- Planted bugs: 40 deliberate mistakes in this part, one at a time: the
  message_hash replacement left out on either side, a second request allowed, the
  group check or the random check dropped, a cookie not echoed, a second dummy
  record sent, a key counter not reset, the update limit off by two, the read
  generation not advanced, a request not answered, a trailing message after a
  KeyUpdate allowed, the timeout timer that does nothing, a read timeout made
  permanent, a resumable reader that drops a byte, a fatal alert that does not end
  writes. All fail a test; four needed a test of their own, and one check, that a
  server's second ServerHello keeps the request's cipher suite, was removed because
  it cannot be reached.
