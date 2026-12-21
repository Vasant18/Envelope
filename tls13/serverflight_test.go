package tls13

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// fixedSigner stands in for RFC 8448's RSA key, which the RFC does not print.
// It returns the RFC's signature, and keeps what it was asked to sign so the
// test can check that the server asked for the right thing.
type fixedSigner struct {
	pub    crypto.PublicKey
	sig    []byte
	digest []byte
	opts   crypto.SignerOpts
	calls  int
}

func (f *fixedSigner) Public() crypto.PublicKey { return f.pub }
func (f *fixedSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	f.calls++
	f.digest, f.opts = append([]byte(nil), digest...), opts
	return f.sig, nil
}

func readN(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("reading %d bytes: %v", n, err)
	}
	return b
}

// The server, given RFC 8448's ClientHello and the RFC server's random and
// key, must write the RFC's ServerHello record and its encrypted flight byte
// for byte, then accept the RFC's client Finished and read the RFC's client
// application data. Only the RSA signature is not recomputed: the test
// checks it was asked to sign the right digest instead.
func TestServerReplaysRFC8448(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	certMsg, err := handshake.ParseCertificate(tr.Certificate[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(certMsg.Chain[0].DER)
	if err != nil {
		t.Fatal(err)
	}
	cvMsg, err := handshake.ParseCertificateVerify(tr.CertificateVerify[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	eeMsg, err := handshake.ParseEncryptedExtensions(tr.EncryptedExtensions[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	shMsg, err := handshake.ParseServerHello(tr.ServerHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}

	signer := &fixedSigner{pub: leaf.PublicKey, sig: cvMsg.Signature}
	randomness := append(append([]byte(nil), shMsg.Random[:]...), tr.ServerX25519Private...)
	var keylog bytes.Buffer
	cfg := &ServerConfig{
		Identity: &certs.Identity{Chain: [][]byte{certMsg.Chain[0].DER}, Key: signer},
		// The RFC's server echoes three extensions of its own.
		ExtraExtensions: eeMsg.Extensions,
		Rand:            bytes.NewReader(randomness),
		KeyLog:          keysched.NewKeyLog(&keylog),
	}
	client, srv, done := serve(t, cfg)

	if _, err := client.Write(tr.ClientHelloRecord); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, client, len(tr.ServerHelloRecord)); !bytes.Equal(got, tr.ServerHelloRecord) {
		t.Fatalf("ServerHello record\n got %x\nwant %x", got, tr.ServerHelloRecord)
	}
	if got := readN(t, client, len(tr.ServerFlightRecord)); !bytes.Equal(got, tr.ServerFlightRecord) {
		t.Fatalf("server flight record\n got %x\nwant %x", got, tr.ServerFlightRecord)
	}
	go io.Copy(io.Discard, client)
	if _, err := client.Write(tr.ClientFinishedRecord); err != nil {
		t.Fatal(err)
	}
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}

	// The signature was asked for under the RFC's own transcript.
	suite, _ := keysched.SuiteByID(TLSAES128GCMSHA256)
	tx := keysched.NewTranscript(suite)
	for _, m := range [][]byte{tr.ClientHello, tr.ServerHello, tr.EncryptedExtensions, tr.Certificate} {
		tx.Add(m)
	}
	want := sha256.Sum256(SignedContent(true, tx.Sum()))
	pss, ok := signer.opts.(*rsa.PSSOptions)
	if signer.calls != 1 || !bytes.Equal(signer.digest, want[:]) || !ok || pss.Hash != crypto.SHA256 || pss.SaltLength != rsa.PSSSaltLengthEqualsHash {
		t.Errorf("the server asked to sign %x (%d calls, %#v), want %x", signer.digest, signer.calls, signer.opts, want)
	}

	// The RFC's client sends application data under its first application key.
	go client.Write(tr.ClientApplicationDataRecord)
	got := make([]byte, len(tr.ClientApplicationData))
	if _, err := io.ReadFull(srv, got); err != nil || !bytes.Equal(got, tr.ClientApplicationData) {
		t.Fatalf("application data %x (%v), want %x", got, err, []byte(tr.ClientApplicationData))
	}

	// The key log has all four secrets, the application ones matching the RFC.
	for label, secret := range map[string][]byte{
		keysched.LabelClientHandshake: tr.ClientHandshakeTraffic.Expanded,
		keysched.LabelServerHandshake: tr.ServerHandshakeTraffic.Expanded,
		keysched.LabelClientTraffic0:  tr.ClientApplicationTraffic.Expanded,
		keysched.LabelServerTraffic0:  tr.ServerApplicationTraffic.Expanded,
	} {
		line := fmt.Sprintf("%s %x %x\n", label, shMsgClientRandom(t, tr), secret)
		if !bytes.Contains(keylog.Bytes(), []byte(line)) {
			t.Errorf("the key log lacks %q", line)
		}
	}
	if st := srv.ConnectionState(); st.CipherSuite != TLSAES128GCMSHA256 || st.Group != handshake.GroupX25519 || st.SignatureScheme != RSAPSSSHA256 || st.ServerName != "server" {
		t.Errorf("state %+v", st)
	}
}

func shMsgClientRandom(t *testing.T, tr *rfc8448.Trace) []byte {
	ch, err := handshake.ParseClientHello(tr.ClientHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	return ch.Random[:]
}

// An independent client, for every cipher suite, key kind and group,
// completes the handshake, checks everything a client checks, and exchanges
// data in both directions under the application keys.
func TestAFullHandshakeForEverySuiteKeyAndGroup(t *testing.T) {
	ca, ids := testPKI(t)
	suites := []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256}
	for kind, id := range ids {
		for _, suite := range suites {
			for _, group := range []uint16{handshake.GroupX25519, handshake.GroupSecp256r1} {
				name := fmt.Sprintf("%s/%s/%s", kind, suiteName(suite), handshake.GroupName(group))
				t.Run(name, func(t *testing.T) {
					client, srv, done := serve(t, &ServerConfig{Identity: id, CipherSuites: []uint16{suite}})
					c := newRawClient(t, client)
					c.handshake(ClientConfig{ServerName: "localhost", Groups: []uint16{group}}, ca.Pool(), "localhost")
					if err := result(t, done); err != nil {
						t.Fatal(err)
					}
					st := srv.ConnectionState()
					if st.CipherSuite != suite || st.Group != group || st.ServerName != "localhost" || st.Version != handshake.VersionTLS13 {
						t.Errorf("state %+v", st)
					}

					// Client to server, under the client application key.
					msg := bytes.Repeat([]byte("client says hello. "), 1000)
					go c.writer(c.clientApp).Write(record.ApplicationData, msg)
					got := make([]byte, len(msg))
					if _, err := io.ReadFull(srv, got); err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("server read %d bytes, %v", len(got), err)
					}
					// Server to client, under the server application key.
					reply := bytes.Repeat([]byte("server says hello. "), 3000)
					go srv.Write(reply)
					var back []byte
					for len(back) < len(reply) {
						rec, err := c.nextRecord()
						if err != nil || rec.Type != record.ApplicationData {
							t.Fatalf("%v %v", err, rec.Type)
						}
						back = append(back, rec.Fragment...)
					}
					if !bytes.Equal(back, reply) {
						t.Error("the reply came back changed")
					}
				})
			}
		}
	}
}

func TestEncryptedExtensionsCarryTheSelectedProtocol(t *testing.T) {
	ca, ids := testPKI(t)
	client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: []string{"http/1.1", "h2"}})
	c := newRawClient(t, client)
	c.sendHello(ClientConfig{ServerName: "localhost", ALPN: []string{"h2", "http/1.1"}}, nil)
	c.readServerHello()
	c.readFlight(ca.Pool(), "localhost")
	c.finish()
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}
	ee, err := handshake.ParseEncryptedExtensions(c.flight[0].Body[0:])
	if err != nil || ee.ALPN != "http/1.1" {
		t.Errorf("the server chose %q (%v); it prefers http/1.1 whatever order the client lists", ee.ALPN, err)
	}
}

// A client that sends no ALPN gets none, and a server that has none selects none.
func TestNoProtocolIsSelectedWhenEitherSideOffersNone(t *testing.T) {
	ca, ids := testPKI(t)
	for name, c := range map[string]struct {
		server []string
		client []string
	}{"client offers none": {[]string{"http/1.1"}, nil}, "server speaks none": {nil, []string{"http/1.1"}}} {
		t.Run(name, func(t *testing.T) {
			client, srv, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: c.server})
			rc := newRawClient(t, client)
			rc.handshake(ClientConfig{ServerName: "localhost", ALPN: c.client}, ca.Pool(), "localhost")
			if err := result(t, done); err != nil {
				t.Fatal(err)
			}
			if ee, _ := handshake.ParseEncryptedExtensions(rc.flight[0].Body); ee.ALPN != "" || srv.ConnectionState().ALPN != "" {
				t.Errorf("selected %q", ee.ALPN)
			}
		})
	}
}

func TestUnsupportedProtocolIsRefusedBeforeTheServerHello(t *testing.T) {
	_, ids := testPKI(t)
	client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: []string{"http/1.1"}})
	c := newRawClient(t, client)
	c.sendHello(ClientConfig{ServerName: "localhost", ALPN: []string{"h2", "spdy/3"}}, nil)
	// The alert is plaintext: no keys exist yet.
	rec, err := c.rd.Read()
	if err != nil || rec.Type != record.Alert {
		t.Fatalf("%v %+v", err, rec)
	}
	if a, _ := record.ParseAlert(rec.Fragment); a == nil || a.Description != record.NoApplicationProtocol || a.Level != record.LevelFatal {
		t.Errorf("alert %+v", a)
	}
	if d, ok := alertOf(result(t, done)); !ok || d != record.NoApplicationProtocol {
		t.Error("the server did not report no_application_protocol")
	}
}

func TestSignatureNegotiationFaults(t *testing.T) {
	_, ids := testPKI(t)
	cases := []struct {
		name   string
		id     certs.KeyKind
		mutate func(*handshake.ClientHello)
		want   record.AlertDescription
	}{
		{"no signature_algorithms", certs.ECDSAP256, func(ch *handshake.ClientHello) {
			ch.Extensions = without(ch.Extensions, handshake.ExtSignatureAlgorithms)
		}, record.MissingExtension},
		{"only RSA schemes offered to an ECDSA key", certs.ECDSAP256, func(ch *handshake.ClientHello) {
			ch.Extensions = replace(ch.Extensions, handshake.SignatureAlgorithmsExtension(RSAPSSSHA256, RSAPSSSHA384))
		}, record.HandshakeFailure},
		{"only ECDSA offered to an RSA key", certs.RSA2048, func(ch *handshake.ClientHello) {
			ch.Extensions = replace(ch.Extensions, handshake.SignatureAlgorithmsExtension(ECDSAP256SHA256))
		}, record.HandshakeFailure},
		{"an empty list", certs.Ed25519, func(ch *handshake.ClientHello) {
			ch.Extensions = replace(ch.Extensions, handshake.SignatureAlgorithmsExtension())
		}, record.DecodeError},
		{"only schemes the server cannot make", certs.Ed25519, func(ch *handshake.ClientHello) {
			ch.Extensions = replace(ch.Extensions, handshake.SignatureAlgorithmsExtension(0x0401, 0x0201, 0x0a0a))
		}, record.HandshakeFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _, done := serve(t, &ServerConfig{Identity: ids[tc.id]})
			c := newRawClient(t, client)
			c.sendHello(ClientConfig{ServerName: "localhost"}, tc.mutate)
			rec, err := c.rd.Read()
			if err != nil || rec.Type != record.Alert {
				t.Fatalf("%v %+v", err, rec)
			}
			if a, _ := record.ParseAlert(rec.Fragment); a == nil || a.Description != tc.want {
				t.Errorf("alert %+v, want %s", a, tc.want)
			}
			if d, ok := alertOf(result(t, done)); !ok || d != tc.want {
				t.Errorf("server alert %v", d)
			}
		})
	}
}

func without(exts []handshake.Extension, t uint16) []handshake.Extension {
	var out []handshake.Extension
	for _, e := range exts {
		if e.Type != t {
			out = append(out, e)
		}
	}
	return out
}

func replace(exts []handshake.Extension, with handshake.Extension) []handshake.Extension {
	out := without(exts, with.Type)
	return append(out, with)
}

func TestAServerWithoutAnIdentityFailsCleanly(t *testing.T) {
	for _, id := range []*certs.Identity{nil, {}, {Chain: [][]byte{{1}}}} {
		client, _, done := serve(t, &ServerConfig{Identity: id})
		go client.Write(nil)
		if err := result(t, done); err == nil {
			t.Error("a server with no certificate and key completed a handshake")
		}
	}
}

// What the server does when the client's last flight is wrong. Each case
// stops the raw client at the Finished and sends something else.
func TestClientFlightFaults(t *testing.T) {
	ca, ids := testPKI(t)
	type step func(c *rawClient)
	cases := []struct {
		name string
		send step
		want record.AlertDescription
	}{
		{"a Finished that does not match", func(c *rawClient) {
			body := c.finishedBody()
			body[7] ^= 1
			c.writer(c.clientHS).Write(record.Handshake, handshake.FinishedMessage(body).Raw)
		}, record.DecryptError},
		{"a Finished of the wrong length", func(c *rawClient) {
			c.writer(c.clientHS).Write(record.Handshake, handshake.FinishedMessage(c.finishedBody()[:31]).Raw)
		}, record.DecodeError},
		{"another message where Finished is due", func(c *rawClient) {
			c.writer(c.clientHS).Write(record.Handshake, record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal())
		}, record.UnexpectedMessage},
		{"application data before Finished", func(c *rawClient) {
			c.writer(c.clientHS).Write(record.ApplicationData, []byte("too early"))
		}, record.UnexpectedMessage},
		{"a message after Finished in the same record", func(c *rawClient) {
			m := handshake.FinishedMessage(c.finishedBody())
			c.writer(c.clientHS).Write(record.Handshake, append(m.Raw, record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal()...))
		}, record.UnexpectedMessage},
		{"a Finished under the application key", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, handshake.FinishedMessage(c.finishedBody()).Raw)
		}, record.BadRecordMAC},
		{"a Finished under the server's key", func(c *rawClient) {
			c.writer(c.serverHS).Write(record.Handshake, handshake.FinishedMessage(c.finishedBody()).Raw)
		}, record.BadRecordMAC},
		{"a plaintext Finished", func(c *rawClient) {
			record.NewWriter(c.conn).Write(record.Handshake, handshake.FinishedMessage(c.finishedBody()).Raw)
		}, record.UnexpectedMessage},
		{"an empty handshake record", func(c *rawClient) {
			// Sent directly: the writer writes nothing for empty content.
			rec, _ := c.clientHS.Seal(record.Handshake, nil, 0)
			c.conn.Write(rec.Marshal())
		}, record.UnexpectedMessage},
		{"an oversized record", func(c *rawClient) {
			c.conn.Write([]byte{23, 3, 3, 0x41, 0x01}) // 16641 bytes, one over the limit
		}, record.RecordOverflow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
			c := newRawClient(t, client)
			c.sendHello(ClientConfig{ServerName: "localhost"}, nil)
			c.readServerHello()
			c.readFlight(ca.Pool(), "localhost")
			go tc.send(c)

			// The server's alert is under its application key, which it
			// switched to when it sent Finished.
			a, err := c.alertFromServer()
			if err != nil || a.Level != record.LevelFatal || a.Description != tc.want {
				t.Fatalf("alert %+v (%v), want fatal %s", a, err, tc.want)
			}
			if d, ok := alertOf(result(t, done)); !ok || d != tc.want {
				t.Errorf("the server reported %v", d)
			}
		})
	}
}

func TestClientFinishedMayBeSplitAcrossRecords(t *testing.T) {
	ca, ids := testPKI(t)
	client, srv, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
	c := newRawClient(t, client)
	c.sendHello(ClientConfig{ServerName: "localhost"}, nil)
	c.readServerHello()
	c.readFlight(ca.Pool(), "localhost")
	raw := handshake.FinishedMessage(c.finishedBody()).Raw
	w := c.writer(c.clientHS)
	// The compatibility change_cipher_spec may come first, and the Finished
	// may arrive a byte at a time.
	record.NewWriter(c.conn).Write(record.ChangeCipherSpec, []byte{1})
	for i := range raw {
		if _, err := w.Write(record.Handshake, raw[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}
	go c.writer(c.clientApp).Write(record.ApplicationData, []byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("%q %v", buf, err)
	}
}

func TestClientThatLeavesOrAbortsDuringTheHandshake(t *testing.T) {
	ca, ids := testPKI(t)
	t.Run("closes after the ServerHello", func(t *testing.T) {
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		c := newRawClient(t, client)
		c.sendHello(ClientConfig{ServerName: "localhost"}, nil)
		c.readServerHello()
		go client.Close()
		if err := result(t, done); err == nil {
			t.Error("no error")
		} else if _, ok := alertOf(err); ok {
			t.Errorf("a vanished client is not a protocol fault: %v", err)
		}
	})
	t.Run("sends an alert instead of Finished", func(t *testing.T) {
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		c := newRawClient(t, client)
		c.sendHello(ClientConfig{ServerName: "localhost"}, nil)
		c.readServerHello()
		c.readFlight(ca.Pool(), "localhost")
		go c.writer(c.clientHS).Write(record.Alert, record.MarshalAlert(record.LevelFatal, record.BadCertificate))
		err := result(t, done)
		var ae *record.AlertError
		if !asAlert(err, &ae) || ae.Description != record.BadCertificate {
			t.Fatalf("%v", err)
		}
		// The server does not answer an alert with an alert.
		client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := client.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Errorf("the server wrote %d more bytes after the client's alert", n)
		}
	})
	t.Run("sends garbage after the ClientHello", func(t *testing.T) {
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		c := newRawClient(t, client)
		c.sendHello(ClientConfig{ServerName: "localhost"}, nil)
		c.readServerHello()
		go io.Copy(io.Discard, client) // the server's alert
		go client.Write(bytes.Repeat([]byte{0xff}, 40))
		if err := result(t, done); err == nil {
			t.Error("no error")
		}
	})
	t.Run("never answers", func(t *testing.T) {
		clientEnd, serverEnd := net.Pipe()
		defer clientEnd.Close()
		serverEnd.SetDeadline(time.Now().Add(300 * time.Millisecond))
		srv := Server(serverEnd, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		go clientEnd.Write(nil)
		start := time.Now()
		if err := srv.Handshake(); err == nil || time.Since(start) > 3*time.Second {
			t.Errorf("%v after %v", err, time.Since(start))
		}
	})
}

func TestAnotherProtocolOnTheTLSPort(t *testing.T) {
	_, ids := testPKI(t)
	for name, data := range map[string][]byte{
		"plain HTTP":     []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"not TLS at all": bytes.Repeat([]byte{0x01}, 32),
		"TLS 1.2 only": func() []byte {
			ch := &handshake.ClientHello{
				LegacyVersion: handshake.VersionTLS12, SessionID: nil,
				CipherSuites: []uint16{0xc02f}, CompressionMethods: []byte{0},
				Extensions: []handshake.Extension{handshake.SupportedGroupsExtension(29)},
			}
			return helloBytes(t, ch)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
			go io.Copy(io.Discard, client) // whatever the server answers
			go client.Write(data)
			err := result(t, done)
			if err == nil {
				t.Fatal("no error")
			}
			if name == "TLS 1.2 only" {
				if d, ok := alertOf(err); !ok || d != record.ProtocolVersion {
					t.Errorf("%v", err)
				}
			}
		})
	}
}

func TestNoCompatibilityRecordWithoutASessionID(t *testing.T) {
	_, ids := testPKI(t)
	for _, withID := range []bool{true, false} {
		client, _, _ := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		c := newRawClient(t, client)
		c.sendHello(ClientConfig{ServerName: "localhost"}, func(ch *handshake.ClientHello) {
			if !withID {
				ch.SessionID = nil
			}
		})
		if rec, err := c.rd.Read(); err != nil || rec.Type != record.Handshake {
			t.Fatalf("%v %+v", err, rec)
		}
		rec, err := c.rd.Read()
		if err != nil {
			t.Fatal(err)
		}
		if withID != (rec.Type == record.ChangeCipherSpec) {
			t.Errorf("session id %v: second record is %s", withID, rec.Type)
		}
	}
}

type scriptedConn struct {
	net.Conn
	r io.Reader
}

func (c *scriptedConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *scriptedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *scriptedConn) Close() error                     { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

// Whatever follows a valid ClientHello, the server ends the handshake with an
// error: it does not panic, hang or accept bytes it cannot have authenticated.
func FuzzServerHandshakeAfterTheHello(f *testing.F) {
	cl, err := NewClient(ClientConfig{ServerName: "localhost"})
	if err != nil {
		f.Fatal(err)
	}
	hello := helloBytes(f, cl.Hello)
	id := testIdentity(f)
	f.Add([]byte{})
	f.Add([]byte{23, 3, 3, 0, 5, 1, 2, 3, 4, 5})
	f.Add([]byte{20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 32})
	f.Add(bytes.Repeat([]byte{0xff}, 100))
	f.Fuzz(func(t *testing.T, after []byte) {
		conn := &scriptedConn{r: io.MultiReader(bytes.NewReader(hello), bytes.NewReader(after))}
		srv := Server(conn, &ServerConfig{Identity: id})
		if err := srv.Handshake(); err == nil {
			t.Fatalf("a handshake completed from %x", after)
		}
	})
}
