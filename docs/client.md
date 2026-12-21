# The client, end to end

The server proved it could be written. The client has the harder half of the
job: it is the one that has to decide whether to believe what it is told. Every
check a server skips, a client must make, and a client that skips one is a
client anyone can lie to.

```
envelope get -v https://example.com/
envelope get -roots certs/ca.pem -cert certs/client.pem -key certs/client.key https://localhost:17706/
```

## 1. The steps

1. Send the ClientHello. Its record carries the legacy version TLS 1.0, as
   clients do, because old middleboxes balk at a first record that says 1.2.
2. Read the ServerHello and check it (the earlier part's checks), then derive
   the handshake keys. From here on the client's alerts go out under those keys.
3. Read the server's flight, checking each message as it arrives.
4. Send the client's own flight under the client's handshake keys.
5. Switch to the application keys, which come from the transcript through the
   *server's* Finished, whatever the client sends after it.

The compatibility `change_cipher_spec` goes out before the second flight, and
only if the ClientHello carried a session id. RFC 8448's client sent none, and
the replay below shows its trace has no such record.

## 2. What each message of the flight must satisfy

| Message | The client refuses it if | Alert |
|---|---|---|
| EncryptedExtensions | it carries an extension the client did not offer (`supported_groups` is the one a server may add unasked), or selects a protocol the client did not offer | `unsupported_extension`, `illegal_parameter` |
| CertificateRequest | `signature_algorithms` is missing; it comes after the Certificate | `missing_extension`, `unexpected_message` |
| Certificate | the request context is not empty, the list is empty, an entry carries an extension, a certificate does not parse, or the chain fails section 3 | `illegal_parameter`, `decode_error`, `unsupported_extension`, `bad_certificate`, then see below |
| CertificateVerify | the scheme was not offered, or the signature does not verify against the leaf's key over the transcript so far | `illegal_parameter`, `decrypt_error` |
| Finished | the MAC does not match the transcript | `decrypt_error` |

Anything out of order, a record of the wrong type, or a second message of a kind
is `unexpected_message`; a message split across records is read as one; a
server that leaves, or sends its own alert, is reported as that and not
answered.

The CertificateVerify check is what binds the certificate to *this* connection.
The chain says that whoever holds a key is called `example.com`; the signature
says that whoever is on the other end of this handshake holds it. RFC 8448's
real RSA signature verifies against the certificate in the same trace with the
content built here, which is how the context string and the transcript hash are
known to be right.

## 3. Checking a chain by hand

`certs.VerifyChain` takes the chain the server sent, the roots the client
trusts, the name, the time and the intended use, and builds a path from the leaf
to a trusted certificate. `crypto/x509` parses the certificates and does the
arithmetic of a signature; every decision is made in `certs/verify.go`.

| Check | What it needs |
|---|---|
| validity | every certificate on the path is valid now: not before, not after |
| the link | the child's issuer name is the parent's subject name byte for byte, and the parent's key verifies the child's signature |
| who may sign | the parent has basicConstraints with CA set, and if it has a key usage, `keyCertSign` |
| depth | the parent's path length allows the number of intermediates below it |
| use | extended key usage on any certificate of the path, if present, names the intended use (or "any") |
| the unknown | a critical extension nobody here understands refuses the chain |
| the name | the leaf's subject alternative names, not its common name: a name matches label by label, a wildcard is a whole leftmost label standing for one label, an IP address only matches an IP address |
| the end | the path ends at a certificate that is itself trusted, or one signed by a trusted one |

Several decisions are deliberately stricter or narrower than the standard
library's, and the notes in the code say which:

- **SHA-1 and MD5 signatures are refused.** `CheckSignature` still verifies
  SHA-1, so a chain with one SHA-1 link passed the path check until a test signed
  one on purpose and compared with `x509.Verify`.
- **Name constraints are refused, not half-applied.** A CA that carries them
  fails the chain.
- **The work is bounded.** Nineteen certificates sharing a name and a key, each
  a valid signer of the others, make an unbounded search take factorial time. At
  most 100 signature checks are spent and at most 20 certificates accepted.
- **A root with the right name and the wrong key is an unknown authority**, not
  a bad signature: it is a different authority that shares a name.
- **Revocation is not checked.** No CRL, no OCSP. A real client does one or the
  other, or relies on short lifetimes.
- **The system roots are what Apple ships** (the system root keychain) or the
  bundle file on other systems. The operating system's own verifier also applies
  trust settings and distrust lists, which this does not. For anything real, use
  the platform's.

Five thousand random chains, with random faults (expired, not yet valid, not a
CA, no signing right, a path length exceeded, a wrong extended key usage, an
unknown critical extension, a wrong signature under the right name, missing and
reordered intermediates, a different root, a name that does and does not match),
get the same verdict from this code and from `x509.Verify`. About a fifth are
accepted. The first run of that test found a difference at once: a critical
extension on the trusted end of the path was checked by the standard library and
not here.

When the chain is refused, the alert says why as well as the protocol allows:
`unknown_ca` for no path to a trusted certificate, `certificate_expired` for a
date, `bad_certificate` for anything else. Go's client sends `bad_certificate`
for an unknown CA where curl sends `unknown_ca`; either is fatal.

## 4. Mutual TLS

A server that wants to know who the client is sends a CertificateRequest right
after EncryptedExtensions, with the signature schemes it can check. The client
answers, in its own flight, with a Certificate (empty if it has none or none of
its keys suits the schemes asked for), then a CertificateVerify if it sent a
certificate, then Finished. Two details:

- the CertificateVerify signs the transcript through the client's Certificate,
  with `client` in the context string, so a signature made for a server is not
  valid for a client;
- the Finished covers the transcript *including* the client's messages, while the
  application keys were fixed earlier, from the transcript through the server's
  Finished. Both sides compute them at those two points.

The server checks the chain against its client roots for client authentication
(extended key usage `clientAuth`), no name check, and the signature. A server that
only asks serves a client that sends none; one that requires it answers with
`certificate_required`. The client learns of a refusal on its first read, because
its own handshake finished the moment it sent Finished: that is how TLS 1.3 works,
and the tests do the same.

`envelope ca -client` makes a client certificate signed by the same CA;
`envelope serve -clientca ca.pem -clientauth require` asks for it.

## 5. What a real site looks like

```
$ envelope get -v https://example.com/
* TLS 1.3, TLS_AES_128_GCM_SHA256 (0x1301), key exchange x25519 (0x001d), server signature ecdsa_secp256r1_sha256 (0x0403)
* application protocol http/1.1
* certificate 0: "example.com", issued by "Cloudflare TLS Issuing ECC CA 3", ECDSA key, signed with ECDSA-SHA256, valid 2026-11-24 to 2027-02-22, names example.com, *.example.com
* certificate 1: "Cloudflare TLS Issuing ECC CA 3", issued by "SSL.com TLS Transit ECC CA R2", ...
* certificate 2: "SSL.com TLS Transit ECC CA R2", issued by "SSL.com TLS ECC Root CA 2022", ...
* certificate 3: "SSL.com TLS ECC Root CA 2022", issued by "AAA Certificate Services", ECDSA key, signed with SHA256-RSA, ...
* verified by hand: "example.com" -> "Cloudflare TLS Issuing ECC CA 3" -> "SSL.com TLS Transit ECC CA R2" -> "SSL.com TLS ECC Root CA 2022", valid for "example.com" now, usable for server authentication
```

The server sent four certificates. The last is itself a root, cross-signed by an
older one, so the path ends one certificate earlier than the chain does: the
client trusts "SSL.com TLS ECC Root CA 2022" directly. Tickets arrive after the
handshake; the client reads them and drops them (resumption is a later part).
Every site tried here picked `TLS_AES_128_GCM_SHA256` and x25519; Google's leaf
is signed by an RSA intermediate, example.com's chain is all ECDSA.

## 6. How it is checked

- **RFC 8448, byte for byte.** Given the RFC's ClientHello and key, the client
  writes the RFC's ClientHello record, its client Finished record and its
  application data record exactly, then reads the RFC server's data after the
  ticket. The RFC's certificate is trusted as a root, since it is self-signed.
- **Our server, our client**, for every key kind, cipher suite and group (24
  handshakes), and in mutual TLS for every client key kind, with six refusals
  each with the alert the RFC names.
- **Go's TLS 1.3 server**, the same 24 combinations, with and without a client
  certificate; Go's client with a certificate against our mutual TLS server for
  every key kind.
- **OpenSSL's `s_server`**: a page after its tickets, mutual TLS, and the client
  refused for a certificate OpenSSL does not trust. OpenSSL's key log holds the
  four secrets the client derived.
- **Twenty-four misbehaving servers**, scripted: a tampered signature, a scheme
  that was not offered or that the key cannot make, a signature by another key, a
  Finished that is wrong or the wrong length, messages out of order or missing, an
  extension nobody asked for, an ALPN protocol that was not offered, certificates
  with extensions, none, junk or a request context, a flight in plaintext. Each
  gets the alert the RFC names; a flight in records of one byte is accepted; a
  server that hangs up or sends an alert is reported as that.
- **A fuzzer** feeds the client arbitrary server bytes; it always ends in an
  error.
- **Real sites** (opt in, `ENVELOPE_NETWORK=1`): example.com, cloudflare.com,
  github.com, google.com, wikipedia.org and mozilla.org are fetched with the
  system roots and every chain is verified by hand.
- **Planted bugs:** 19 deliberate mistakes in the client, the mutual TLS code and
  the chain checks, one at a time (a Finished never compared, a signature never
  checked, the chain or the name left out, the context string for the wrong side,
  a message left out of the transcript, no extension check, alerts in plaintext,
  tickets refused, no compatibility record, no extended key usage check on the
  client's chain, no `certificate_required`). All 19 fail the tests; two needed a
  test of their own.

`scripts/get.sh` runs the client against `envelope serve` (with and without
mutual TLS) and `openssl s_server`, and fetches real sites when
`ENVELOPE_NETWORK` is set.
