package attack

import (
	"crypto/rand"
	"fmt"
	"net"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
	"github.com/Vasant18/Envelope/tls13"
)

func pipe() (net.Conn, net.Conn) {
	a, b := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	return a, b
}

// transcriptBinding changes the ClientHello on the wire, the way a downgrade
// attack would: the client's first choice of cipher suite disappears.
func transcriptBinding(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	var offered, kept int
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if d != ToServer || n != 0 || rec.Type != record.Handshake {
				return []record.Record{rec}
			}
			msgs, _ := record.SplitMessages(rec.Fragment)
			if len(msgs) != 1 || msgs[0].Type != record.ClientHello {
				return []record.Record{rec}
			}
			ch, err := handshake.ParseClientHello(msgs[0].Body)
			if err != nil || len(ch.CipherSuites) < 2 {
				return []record.Record{rec}
			}
			offered = len(ch.CipherSuites)
			ch.CipherSuites = ch.CipherSuites[1:]
			kept = len(ch.CipherSuites)
			if msg, err := ch.Message(); err == nil {
				rec.Fragment = msg.Raw
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s.close()
	r.step("attacker", "removes the client's first choice from its ClientHello: %d cipher suites become %d", offered, kept)
	r.step("server", "%s", say(s.serr))
	r.step("client", "%s", say(s.cerr))
	if s.ok() || offered == 0 {
		r.Verdict = NotStopped
	}
	return r, nil
}

// downgrade plays a server that pretends the client's TLS 1.3 offer was not
// understood and answers as a TLS 1.2 server.
func downgrade(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	for _, c := range []struct {
		what     string
		sentinel bool
	}{
		{"answers like a TLS 1.2 server that could also speak 1.3: its random ends in the downgrade marker", true},
		{"answers like a plain TLS 1.2 server", false},
	} {
		a, b := pipe()
		cl := tls13.ClientConn(a, e.ClientConfig())
		done := make(chan error, 1)
		go func() { done <- cl.Handshake() }()

		msg, err := record.NewMessageReader(record.NewReader(b)).Next()
		if err != nil {
			return nil, err
		}
		ch, err := handshake.ParseClientHello(msg.Body)
		if err != nil {
			return nil, err
		}
		sh := &handshake.ServerHello{LegacyVersion: handshake.VersionTLS12, SessionID: ch.SessionID, CipherSuite: 0xc02f, NoExtensions: true}
		rand.Read(sh.Random[:])
		if c.sentinel {
			copy(sh.Random[24:], "DOWNGRD\x01")
		}
		m, err := sh.Message()
		if err != nil {
			return nil, err
		}
		if err := record.NewMessageWriter(record.NewWriter(b)).Write(m); err != nil {
			return nil, err
		}
		r.step("attacker", "%s", c.what)
		alert := "none"
		if rec, err := record.NewReader(b).Read(); err == nil && rec.Type == record.Alert {
			if a, err := record.ParseAlert(rec.Fragment); err == nil {
				alert = a.Description.String()
			}
		}
		cerr := <-done
		r.step("client", "%s; the alert it sent: %s", say(cerr), alert)
		if cerr == nil {
			r.Verdict = NotStopped
		}
		a.Close()
		b.Close()
	}
	return r, nil
}

// wrongName: the attacker owns a genuine certificate, from a CA the client
// trusts, for a site of its own.
func wrongName(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	evil, err := e.CA.IssueServer([]string{"evil.test"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		return nil, err
	}
	s := e.session(nil, nil, &tls13.ServerConfig{Identity: evil})
	defer s.close()
	r.step("attacker", "answers a connection meant for localhost with a valid certificate for evil.test, signed by the trusted CA")
	r.step("client", "%s", say(s.cerr))
	if s.cerr == nil {
		r.Verdict = NotStopped
	}
	return r, nil
}

// stolenCertificate: certificates are public. The attacker sends the real
// server's, and signs with a key of its own.
func stolenCertificate(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	key, err := certs.GenerateKey(certs.ECDSAP256)
	if err != nil {
		return nil, err
	}
	s := e.session(nil, nil, &tls13.ServerConfig{Identity: &certs.Identity{Chain: e.Identity.Chain, Key: key}})
	defer s.close()
	r.step("attacker", "sends the real server's certificate, copied from any earlier connection, and signs the handshake with a key of its own")
	r.step("client", "%s", say(s.cerr))
	if s.cerr == nil {
		r.Verdict = NotStopped
	}
	return r, nil
}

// fakeServer plays a server that leaves one message out of its flight, then
// carries on as if the handshake were done and sends application data.
func fakeServer(conn net.Conn, e *Env, omit string) (clientAlert string, err error) {
	hs, err := tls13.ServeKeyExchange(conn, e.ServerConfig())
	if err != nil {
		return "", err
	}
	keys, neg := hs.Keys, hs.Negotiated
	clientHS, serverHS, err := keys.Protectors()
	if err != nil {
		return "", err
	}
	tx := keys.Transcript
	ee, err := (&handshake.EncryptedExtensions{}).Message()
	if err != nil {
		return "", err
	}
	tx.Add(ee.Raw)
	chain := &handshake.Certificate{}
	for _, der := range e.Identity.Chain {
		chain.Chain = append(chain.Chain, handshake.CertificateEntry{DER: der})
	}
	cert, err := chain.Message()
	if err != nil {
		return "", err
	}
	tx.Add(cert.Raw)
	sig, err := tls13.Sign(nil, e.Identity.Key, neg.Signature, tls13.SignedContent(true, tx.Sum()))
	if err != nil {
		return "", err
	}
	cv, err := (&handshake.CertificateVerify{Scheme: neg.Signature, Signature: sig}).Message()
	if err != nil {
		return "", err
	}
	tx.Add(cv.Raw)
	fk, err := keysched.FinishedKey(keys.Suite, keys.ServerSecret)
	if err != nil {
		return "", err
	}
	fin := handshake.FinishedMessage(keysched.FinishedVerifyData(keys.Suite, fk, tx.Sum()))

	var flight []record.Message
	for _, m := range []struct {
		name string
		msg  record.Message
	}{{"EncryptedExtensions", ee}, {"Certificate", cert}, {"CertificateVerify", cv}, {"Finished", fin}} {
		if omit != "all" && m.name != omit {
			flight = append(flight, m.msg)
		}
	}
	wr := record.NewWriter(conn)
	wr.Protect(serverHS)
	if err := record.NewMessageWriter(wr).Write(flight...); err != nil {
		return "", err
	}
	// As if all were well: the page, under the keys still in force.
	// The client may stop reading at the first message it refuses, so the page
	// is written alongside, and the alert read meanwhile.
	go wr.Write(record.ApplicationData, []byte("HTTP/1.1 200 OK\r\n\r\nwelcome, your account is empty"))
	in := record.NewProtectedReader(record.NewReader(conn), clientHS)
	in.AllowCompatCCS = true
	rec, err := in.Read()
	if err != nil {
		return "", err
	}
	if rec.Type != record.Alert {
		return fmt.Sprintf("a %s record", rec.Type), nil
	}
	a, err := record.ParseAlert(rec.Fragment)
	if err != nil {
		return "", err
	}
	return a.Description.String(), nil
}

// fakeClient plays a client that reads the server's flight and then skips its
// own Finished, sending application data at once under the handshake keys.
func fakeClient(conn net.Conn) (serverAlert string, err error) {
	cl, err := tls13.NewClient(tls13.ClientConfig{ServerName: "localhost"})
	if err != nil {
		return "", err
	}
	hello, err := cl.Hello.Message()
	if err != nil {
		return "", err
	}
	wr := record.NewWriter(conn)
	wr.Version = record.VersionTLS10
	if err := record.NewMessageWriter(wr).Write(hello); err != nil {
		return "", err
	}
	wr.Version = record.VersionTLS12
	rd := record.NewReader(conn)
	msg, err := record.NewMessageReader(rd).Next()
	if err != nil {
		return "", err
	}
	sh, err := handshake.ParseServerHello(msg.Body)
	if err != nil {
		return "", err
	}
	kx, err := cl.ProcessServerHello(sh)
	if err != nil {
		return "", err
	}
	clientHS, serverHS, err := kx.Keys.Protectors()
	if err != nil {
		return "", err
	}
	in := record.NewProtectedReader(rd, serverHS)
	in.AllowCompatCCS = true
	msgs := record.NewMessageReader(in)
	for i := 0; i < 4; i++ { // the whole flight, unchecked: this client is an attacker
		m, err := msgs.Next()
		if err != nil {
			return "", err
		}
		kx.Keys.Transcript.Add(m.Raw)
	}
	if err := kx.Keys.Schedule.ExtractMaster(); err != nil {
		return "", err
	}
	_, serverApp, err := kx.Keys.Schedule.ApplicationTraffic(kx.Keys.Transcript.Sum())
	if err != nil {
		return "", err
	}
	serverAppProt, err := tls13.ProtectorFor(kx.Keys.Suite, serverApp)
	if err != nil {
		return "", err
	}

	// No Finished. Data, as if the handshake were over.
	wr.Protect(clientHS)
	if _, err := wr.Write(record.ApplicationData, []byte("GET /account HTTP/1.1\r\n\r\n")); err != nil {
		return "", err
	}
	rec, err := record.NewProtectedReader(rd, serverAppProt).Read()
	if err != nil {
		return "", err
	}
	if rec.Type != record.Alert {
		return fmt.Sprintf("a %s record", rec.Type), nil
	}
	a, err := record.ParseAlert(rec.Fragment)
	if err != nil {
		return "", err
	}
	return a.Description.String(), nil
}

func skippedMessages(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	for _, omit := range []string{"Certificate", "CertificateVerify", "Finished", "all"} {
		a, b := pipe()
		cl := tls13.ClientConn(a, e.ClientConfig())
		done := make(chan error, 1)
		go func() { done <- cl.Handshake() }()
		alert, err := fakeServer(b, e, omit)
		cerr := <-done
		if err != nil {
			return nil, fmt.Errorf("the attacker's server: %w", err)
		}
		what := "leaves out its " + omit + " and sends a page"
		if omit == "all" {
			what = "sends nothing after the ServerHello except a page, never authenticating at all"
		}
		r.step("attacker", "as a server, %s", what)
		r.step("client", "%s; it sent the alert %s", say(cerr), alert)
		if cerr == nil {
			r.Verdict = NotStopped
		}
		a.Close()
		b.Close()
	}

	// And the other way: a client that never sends its Finished.
	a, b := pipe()
	srv := tls13.Server(b, e.ServerConfig())
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	alert, err := fakeClient(a)
	serr := <-done
	if err != nil {
		return nil, fmt.Errorf("the attacker's client: %w", err)
	}
	r.step("attacker", "as a client, skips its Finished and sends a request")
	r.step("server", "%s; it sent the alert %s", say(serr), alert)
	if serr == nil {
		r.Verdict = NotStopped
	}
	a.Close()
	b.Close()
	return r, nil
}

func changeCipherSpecs(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	ccs := record.Record{Type: record.ChangeCipherSpec, Version: record.VersionTLS12, Fragment: []byte{1}}

	// In the middle of a handshake message.
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if d == ToServer && n == 0 && rec.Type == record.Handshake && len(rec.Fragment) > 20 {
				first := record.Record{Type: record.Handshake, Version: rec.Version, Fragment: rec.Fragment[:20]}
				second := record.Record{Type: record.Handshake, Version: rec.Version, Fragment: rec.Fragment[20:]}
				return []record.Record{first, ccs, second}
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	r.step("attacker", "slips a change_cipher_spec into the middle of the client's ClientHello")
	r.step("server", "%s", say(s.serr))
	if s.serr == nil {
		r.Verdict = NotStopped
	}
	s.close()

	// A flood of them in the handshake.
	s = e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if d == ToServer && n == 1 && rec.Type == record.ChangeCipherSpec {
				out := make([]record.Record, 12)
				for i := range out {
					out[i] = rec
				}
				return out
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	r.step("attacker", "turns the client's one compatibility change_cipher_spec into twelve")
	r.step("server", "%s", say(s.serr))
	if s.serr == nil {
		r.Verdict = NotStopped
	}
	s.close()

	// After the handshake.
	var count counter
	s = e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if s.armed.Load() && d == ToServer && count.next(d) == 0 {
				return []record.Record{rec, ccs}
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s.close()
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	go s.client.Write([]byte("transfer 100 to alice"))
	r.step("attacker", "adds a change_cipher_spec after the first data record, once the handshake is over")
	got, err := readN(s.server, 21)
	r.step("server", "reads %q", got)
	if err != nil {
		return nil, err
	}
	_, err = s.server.Read(make([]byte, 1))
	r.step("server", "the extra record: %s", say(err))
	if err == nil {
		r.Verdict = NotStopped
	}
	return r, nil
}

func recordOverflow(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	s := e.session(nil, nil, nil)
	defer s.close()
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	errc := make(chan error, 1)
	go func() {
		_, err := s.server.Read(make([]byte, 1))
		errc <- err
	}()
	// A header that claims 16641 bytes, one more than a protected record may hold.
	if err := s.relay.Inject(ToServer, []byte{byte(record.ApplicationData), 3, 3, 0x41, 0x01}); err != nil {
		return nil, err
	}
	r.step("attacker", "sends a record header that claims 16641 bytes, and no body")
	err := <-errc
	r.step("server", "%s, before reading a byte of the body", say(err))
	_, cerr := s.client.Read(make([]byte, 1))
	r.step("client", "told so: %s", say(cerr))
	if err == nil {
		r.Verdict = NotStopped
	}
	return r, nil
}
