# Termination in front of a backend

Most servers never speak TLS themselves. A proxy in front of them does: it
accepts the client's TLS connection, reads the request in the clear, and passes it
on. That is **TLS termination**, and it is why a load balancer, a CDN or a web
application firewall can do anything with encrypted traffic at all: the encryption
ends at their door.

`envelope proxy` is that proxy, built on the TLS 1.3 server of this project:

```
client ──TLS 1.3──▶ envelope proxy ──plain HTTP──▶ backend
                         │                   or
                    (reads the request)      └──TLS 1.3 again──▶ backend
```

```
envelope ca -dir certs
envelope backend                                   # a plain-HTTP server that prints what it gets
envelope proxy -cert certs/server.pem -key certs/server.key \
    -backend http://127.0.0.1:17709 -inspect -waf
envelope get -roots certs/ca.pem -X POST -d 'user=bob&password=hunter2' https://localhost:17708/login
```

## 1. Who sees what

| Place | Sees |
|---|---|
| A tap between the client and the proxy (`envelope tap`) | TLS records: sizes and types, and the handshake. No method, no path, no header, no body. |
| The proxy | The whole request, after decryption: `-inspect` prints it. |
| The wire from the proxy to the backend, if plain HTTP | The whole request again. Whoever is on that network reads it. |
| The backend | The request, and what the proxy added about the connection. |

`scripts/proxy.sh` puts a tap in front of the proxy, sends a form with a password,
and checks that the password is in the proxy's output and the backend's log and in
**none** of the bytes the tap saved.

The consequence is a trade, not a feature. Terminating TLS lets the proxy inspect,
cache, route and log, and it makes the proxy the one place where all the plaintext
is. The leg after it is yours to protect: plain HTTP is fine on one machine or a
private network you trust, and not across one you do not.

## 2. Forwarding in the clear, or encrypting again

`-backend http://host:port` forwards in the clear. `-backend https://host:port`
makes a second TLS connection, with this project's own client, and checks the
backend's certificate against `-roots` (or the system's, or nothing with `-k`).
The proxy decrypts and encrypts again; this is called **bridging**, and it is what
a WAF in front of an HTTPS-only application does. The plaintext is still in the
proxy's memory, but never on a network.

A backend that fails (down, a certificate that is not trusted) is a `502 bad
gateway` to the client, and the proxy goes on serving.

## 3. What the proxy says about the connection

The backend sees a connection from the proxy, not from the client. The proxy passes
on what it knows, in headers:

| Header | Value |
|---|---|
| `X-Forwarded-For` | the client's address |
| `X-Forwarded-Proto` | `https` |
| `X-Forwarded-Host` | the `Host` the client asked for (the `Host` header itself is passed on unchanged) |
| `X-Envelope-Tls` | version, cipher suite, key exchange group, and `full` or `resumed` |
| `X-Envelope-Sni` | the server name in the ClientHello |
| `X-Client-Cert-Subject`, `-Issuer`, `-Sha256` | the client certificate, if the handshake checked one: the whole distinguished names (RFC 4514) and the SHA-256 of the certificate |

**A client must not be able to write these.** If a request arrives with its own
`X-Forwarded-For: 10.0.0.1` or `X-Client-Cert-Subject: admin`, and the proxy only
adds to the headers, a backend that trusts them is told what the client wants it to
believe. So the proxy removes `Forwarded`, `X-Real-Ip` and everything starting with
`X-Forwarded-`, `X-Envelope-` or `X-Client-Cert-` before it sets its own.

The comparison is after lower-casing and turning `_` into `-`. A backend that maps
headers to environment variables (CGI, WSGI, PHP) cannot tell `X_Client_Cert_Subject`
from `X-Client-Cert-Subject`, so a client could write the first and have it taken for
the second; the first version of this filter let `X-Forwarded_For` through, and a
test caught it.

A client's request trailers (headers sent after the body) are dropped too: a backend
that merges them into the headers would otherwise take `X-Client-Cert-Subject` from one.

Values taken from the connection are encoded, not cleaned: printable ASCII stays and
every other byte (and `%`) becomes `%XX`, so a name cannot add a line to the request
and two different names never come out alike (cutting out the characters that do not
fit would make `alïce` and `alce` the same person). The certificate is reported as its
full distinguished name and a fingerprint, not a common name picked out of it. This
proxy overwrites `X-Forwarded-For` rather than appending to it, since it is the first
hop: behind another proxy that should be trusted, that would be a different decision.

Client certificates work as before (`-clientca`, `-clientauth request|require`), and
the identity headers are still there on a resumed connection, because the ticket
remembers the certificate (see [resumption](resumption.md)).

## 4. What a WAF does with the plaintext

`-waf` shows why the plaintext matters. It checks the path, the query, every header
value and the body against a few signatures: path traversal (`../`), SQL injection
(`' or 1=1`, `union select`), script injection, shell function injection (the
shape of the Shellshock attack) and a JNDI lookup (the shape of the Log4Shell
attack). A match is a `403` and the request never reaches the backend. Each value is
decoded up to three times first, so `%2e%2e%2f` and `%252e%252e%252f` are caught;
a signature check that looks at the raw bytes is one `%` away from missing it.

These five rules are a demonstration. A real WAF has parsers for each content type,
scoring, per-application tuning, and streaming inspection; this reads the body in
memory up to `-maxbody` (1 MiB; larger is `413`). Signatures are also only as good as
their list, and an attacker has the decoder's behaviour to study. The point is
narrower: none of this is possible on a connection the proxy cannot read.

## 5. What is left to net/http

HTTP parsing is not this project's work, and not in scope: `net/http` reads the
request and the response and does the reverse proxying. That is a choice with a
consequence for request smuggling, where the proxy and the backend disagree on where
a request ends: Go's server rejects the ambiguous forms (a `Content-Length` with
`Transfer-Encoding`, repeated lengths) and the proxy re-serializes the request, so
what the backend gets is not the bytes the client sent. Writing an HTTP parser to
do the same would be a project of its own (the Ferrum proxy in this repository's
history is one).

## 6. How it was checked

- the backend receives the method, path, query, body and `Host`; the headers above
  are present, and every spoofed one is gone, also with underscores and other case;
- a recording relay on the client side captures the connection: neither the form
  nor the path nor the method is in it, while the proxy's inspect output and the
  backend's log have them;
- 14 requests through the WAF, 3 clean and 11 not (each rule, each place: path,
  query, header, form body, JSON body, and the encodings), each refused request
  absent from the backend's log;
- a body at the limit passes and one byte over is refused; a large response streams;
  a dead backend is a 502 and the next request works;
- an HTTPS backend, trusted and not;
- a client certificate: headers when it is presented, none when it is not, none
  forged, and the same on a resumed connection;
- 12 planted bugs in the proxy, all caught (two needed new tests: the encoding of
  header values, and a check that turned out to be redundant and was removed); a
  thirteenth, not setting `Host` explicitly, changes nothing in this Go version.

`scripts/proxy.sh` runs the whole picture with real processes.
