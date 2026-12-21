# The attack lab

Defences are easy to believe in and hard to see. This part puts an attacker on
the wire between this project's client and server, lets it do what a network
attacker can do, and shows what the protocol did about it. Every scenario runs
live, over real connections, with the real code on both ends.

```
envelope attack              # the list
envelope attack replay       # one, step by step
envelope attack all          # all fourteen, with a summary
```

## 1. The attacker

`attack.Relay` is a connection with a man in the middle: the client talks to
the relay, the relay talks to the server, and a hook sees every *record* that
crosses (the framing is plaintext, the contents are not) and returns what to
send on: the record, nothing, a changed copy, several. It records everything it
sees, which is what a passive attacker keeps. It can also hang up on one end
and write raw bytes of its own.

It cannot tell, from outside, where the handshake ends: the client's Finished
and its first data record are both `application_data` records of about the same
size. The scenarios arm the attack once both handshakes have completed, and
leave the handshake alone until then.

Some scenarios need an attacker that is itself a client or a server. Those are
small scripted peers built on the public pieces of the package: the real
negotiation and key schedule, then a flight with a message left out.

## 2. The record layer

Each of these changes what travels, on a connection that is otherwise fine, and
the receiver ends the connection with an alert.

| Attack | What the attacker does | What stops it |
|---|---|---|
| `bit-flip` | changes one bit of the content, of the tag, or of the version in the header, in either direction | the tag covers the content *and* the header; `bad_record_mac`, no plaintext released |
| `replay` | delivers a record a second time | the nonce is the IV XOR the record's count, and each end keeps its own count; the copy opens under the wrong nonce |
| `reorder` | delivers record 1 before record 0 | the same count |
| `drop` | removes the second of three records | the third is sealed as record 2 and opened as record 1 |
| `truncate` | lets the first part through and hangs up; or drops the last data record and passes the genuine `close_notify` on | a stream that ends without `close_notify` is `io.ErrUnexpectedEOF`, never a clean end; a `close_notify` after a dropped record is out of sequence and fails its tag |
| `record-overflow` | sends a header claiming 16641 bytes | the length is checked when the header arrives, before the body: `record_overflow`, and no memory spent |

None of the counts is sent. That is the design: order, replay and loss are all
detected by two counters that agree, with no sequence number to forge.

## 3. The handshake

| Attack | What the attacker does | What stops it |
|---|---|---|
| `transcript-binding` | removes the client's first choice of cipher suite from its ClientHello in transit | the transcript hash is an input of the key schedule, so the two ends derive different keys and neither can open the other's flight; even with equal keys the Finished is a MAC over the transcript |
| `downgrade` | answers a TLS 1.3 client as a TLS 1.2 server, once with the `DOWNGRD` marker in its random and once without | the marker tells a client that offered 1.3 that it was pushed down: `illegal_parameter`. Without it, a version the client never offered: `protocol_version` |
| `wrong-name` | presents a perfectly valid certificate, from a trusted CA, for `evil.test` | the name the client asked for must be in the certificate: `bad_certificate` |
| `stolen-certificate` | presents the real server's certificate, copied from an earlier connection, and signs with a key of its own | CertificateVerify is a signature with the certificate's key over this transcript: `decrypt_error` |
| `skipped-messages` | as a server, leaves out the Certificate, the CertificateVerify or the Finished, or sends nothing but a page; as a client, skips its Finished and sends a request | each end has a state machine; no application data is accepted until the Finished is checked: `unexpected_message` |
| `change-cipher-spec` | slips a dummy change_cipher_spec into the middle of a handshake message, floods the handshake with twelve, adds one after the handshake | a dummy is accepted only between whole messages, only until the peer's Finished, and only five of them |

The skipped-messages scenario is the one that matters most in practice. The
history of TLS implementations has several in which a state machine let a
message be skipped and the connection went on as if the missing step had
happened: a server that never proved it held the key, a client that took a
session without a Finished. Here the order is enforced where the message is
read, so a peer that omits a step gets an alert, not a session. The five cases
show the three ways it can fail: a message of the wrong type where one is due,
application data where a handshake message is due, and nothing at all.

## 4. What TLS does not do

Two scenarios end differently, on purpose, because an honest lab shows what a
protocol cannot do.

**`stolen-key` is partly stopped.** The attacker records a whole connection
and later steals the server's private key. The recording stays closed: the
session keys came from an ephemeral key exchange and not from the certificate's
key, so the stolen key is not the secret that opens it (the attack tries it as
one, and the record fails its tag; the secret from the key exchange opens it at
once, and that existed only in the two ends' memory). That is forward secrecy.
But the key is still the server's identity. A client that connects to the
attacker's server, holding the stolen key and the real certificate, completes
the handshake and sends its password. TLS cannot tell whose hands the key is in;
that is what certificate lifetimes and revocation are for.

**`rogue-root` is not stopped.** A client trusts a chain that ends at one of its
roots. If an attacker gets its own authority into that list, by an installed
profile, malware or a careless click, then a certificate it signs for
`localhost` is valid, and the whole handshake is verified. The scenario first
shows the same forgery refused with the roots as they should be, then accepted
after one is added. TLS has no way to ask whether a root belongs; the roots are
protected by the operating system, and pinning and certificate transparency
exist because of exactly this.

## 5. What writing the lab found

Two ways to keep a reader busy had no limit.

- A reader dropped the dummy change_cipher_spec records of compatibility mode
  without counting them, so a peer could send them forever, one small record
  each, and the reader would read them forever.
- `Read` skipped records that carry no data, empty ones and post-handshake
  handshake messages, the same way.

Neither grows memory, and a deadline still ends both, but a peer should not be
able to hold a goroutine at will. Five dummies are now the most a reader drops
(one is what a peer in compatibility mode sends) and sixteen records without data
in a row the most a `Read` puts up with; then the connection ends with
`unexpected_message`. Both have tests, and the lab's `change-cipher-spec`
scenario shows the first.

## 6. Fuzzing

`scripts/fuzz.sh [seconds]` runs every fuzz target in the module for the time
given. The list comes from the source (`func Fuzz...` in any test file), so a
parser added without a fuzzer is not skipped silently. There are sixteen:

| Package | Targets |
|---|---|
| `record` | the reader, the message reader, message splitting, opening a record, seal then open |
| `handshake` | ClientHello, ServerHello, the server's four flight messages, CertificateRequest |
| `keysched` | HKDF-Expand-Label, Expand against the standard library |
| `tls13` | negotiation, the server handshake after a valid ClientHello, the client handshake against any server |
| `chacha20poly1305` | seal and open, Poly1305 against a big-integer version |

Each parser's fuzzer also checks that whatever parses encodes back to the same
bytes, so a parser that accepts something its encoder would write differently is
a failure. A run of 8 seconds each found nothing; the corpora are seeded with real
captured handshakes where there are some.

## 7. How it is checked

- Each scenario is a test that checks the verdict and that the account names the
  defence that did the stopping (`bad_record_mac`, `downgrade marker`,
  `CertificateVerify`, and so on), and the whole set runs five times in a row
  under the race detector, since the scenarios use live connections.
- Planted bugs, against the lab: the record count never advanced, the
  truncation check removed, the downgrade marker ignored, both dummy
  change_cipher_spec limits removed, the empty-record limit removed, the header
  length check removed, the Finished type not checked by the server or by the
  client, the signature not checked. All fail a test. One survivor needed a new
  test: the client did not have one for another message arriving where its
  Finished is due.
