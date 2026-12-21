package tls13

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// scriptedServer is a server that does as a test says, step by step, so that
// the client can be shown every way a server can go wrong. It uses the real
// first flight and then builds the rest of the flight itself.
type scriptedServer struct {
	t        *testing.T
	conn     net.Conn
	rd       *record.Reader
	wr       *record.Writer
	hs       *ServerHandshake
	id       *certs.Identity
	clientHS *record.Protector
}

func newScriptedServer(t *testing.T, conn net.Conn, id *certs.Identity, cfg *ServerConfig) *scriptedServer {
	t.Helper()
	s := &scriptedServer{t: t, conn: conn, rd: record.NewReader(conn), wr: record.NewWriter(conn), id: id}
	if cfg == nil {
		cfg = &ServerConfig{}
	}
	cfg.Identity = id
	hs, err := serveKeyExchange(s.rd, s.wr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.hs = hs
	var serverHS *record.Protector
	if s.clientHS, serverHS, err = hs.Keys.Protectors(); err != nil {
		t.Fatal(err)
	}
	s.wr.Protect(serverHS)
	return s
}

// flight describes the server's four messages and what to do to them.
type flight struct {
	extensions []handshake.Extension
	chain      func(*handshake.Certificate)
	scheme     uint16 // 0: the one negotiated
	signWith   *certs.Identity
	badSig     bool
	finished   func([]byte) []byte
	arrange    func([]record.Message) []record.Message
	chunk      int // write the flight in records of this many bytes; 0: all at once
}

func (s *scriptedServer) send(f flight) {
	s.t.Helper()
	keys, neg := s.hs.Keys, s.hs.Negotiated
	tx := keys.Transcript
	ee, err := (&handshake.EncryptedExtensions{Extensions: f.extensions}).Message()
	if err != nil {
		s.t.Fatal(err)
	}
	tx.Add(ee.Raw)
	chain := &handshake.Certificate{}
	for _, der := range s.id.Chain {
		chain.Chain = append(chain.Chain, handshake.CertificateEntry{DER: der})
	}
	if f.chain != nil {
		f.chain(chain)
	}
	cert, err := chain.Message()
	if err != nil {
		s.t.Fatal(err)
	}
	tx.Add(cert.Raw)
	scheme := neg.Signature
	if f.scheme != 0 {
		scheme = f.scheme
	}
	key := s.id.Key
	if f.signWith != nil {
		key = f.signWith.Key
	}
	content := SignedContent(true, tx.Sum())
	var sig []byte
	if sch, ok := lookupScheme(scheme); ok && sch.usable(key.Public()) {
		sig, err = Sign(nil, key, scheme, content)
		if err != nil {
			s.t.Fatal(err)
		}
	} else {
		sig = make([]byte, 64) // a scheme the key cannot make: whatever bytes
	}
	if f.badSig {
		sig[len(sig)/2] ^= 1
	}
	cv, err := (&handshake.CertificateVerify{Scheme: scheme, Signature: sig}).Message()
	if err != nil {
		s.t.Fatal(err)
	}
	tx.Add(cv.Raw)
	fk, err := keysched.FinishedKey(keys.Suite, keys.ServerSecret)
	if err != nil {
		s.t.Fatal(err)
	}
	vd := keysched.FinishedVerifyData(keys.Suite, fk, tx.Sum())
	if f.finished != nil {
		vd = f.finished(vd)
	}
	fin := handshake.FinishedMessage(vd)
	tx.Add(fin.Raw)

	msgs := []record.Message{ee, cert, cv, fin}
	if f.arrange != nil {
		msgs = f.arrange(msgs)
	}
	if f.chunk > 0 {
		var all []byte
		for _, m := range msgs {
			all = append(all, m.Marshal()...)
		}
		for len(all) > 0 {
			n := min(f.chunk, len(all))
			if _, err := s.wr.Write(record.Handshake, all[:n]); err != nil {
				s.t.Fatal(err)
			}
			all = all[n:]
		}
		return
	}
	if err := record.NewMessageWriter(s.wr).Write(msgs...); err != nil {
		s.t.Fatal(err)
	}
}

// clientRecord reads what the client sent next, under its handshake keys.
func (s *scriptedServer) clientRecord() (record.Record, error) {
	in := record.NewProtectedReader(s.rd, s.clientHS)
	in.AllowCompatCCS = true
	return in.Read()
}

func TestClientAgainstAServerThatMisbehaves(t *testing.T) {
	ca, ids := testPKI(t)
	id := ids[certs.ECDSAP256]
	other, _ := certs.NewCA("Other", time.Now())
	stranger, _ := other.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)

	drop := func(typ record.HandshakeType) func([]record.Message) []record.Message {
		return func(ms []record.Message) []record.Message {
			var out []record.Message
			for _, m := range ms {
				if m.Type != typ {
					out = append(out, m)
				}
			}
			return out
		}
	}
	cases := []struct {
		name   string
		client ClientConfig
		f      flight
		want   record.AlertDescription
	}{
		{"a tampered signature", ClientConfig{}, flight{badSig: true}, record.DecryptError},
		{"a signature scheme the client did not offer", ClientConfig{}, flight{scheme: 0x0201}, record.IllegalParameter},
		{"a scheme the certificate's key cannot make", ClientConfig{}, flight{scheme: Ed25519Scheme}, record.DecryptError},
		{"a signature by another key", ClientConfig{}, flight{signWith: stranger}, record.DecryptError},
		{"a Finished that does not match", ClientConfig{}, flight{finished: func(b []byte) []byte { b[3] ^= 1; return b }}, record.DecryptError},
		{"a Finished of the wrong length", ClientConfig{}, flight{finished: func(b []byte) []byte { return b[:20] }}, record.DecodeError},
		{"a Certificate before EncryptedExtensions", ClientConfig{}, flight{arrange: func(m []record.Message) []record.Message { return []record.Message{m[1], m[0], m[2], m[3]} }}, record.UnexpectedMessage},
		{"no Certificate", ClientConfig{}, flight{arrange: drop(record.Certificate)}, record.UnexpectedMessage},
		{"no CertificateVerify", ClientConfig{}, flight{arrange: drop(record.CertificateVerify)}, record.UnexpectedMessage},
		{"EncryptedExtensions twice", ClientConfig{}, flight{arrange: func(m []record.Message) []record.Message { return append([]record.Message{m[0]}, m...) }}, record.UnexpectedMessage},
		{"another message where Finished is due", ClientConfig{}, flight{arrange: func(m []record.Message) []record.Message {
			m[3] = record.Message{Type: record.NewSessionTicket, Body: make([]byte, 32)}
			return m
		}}, record.UnexpectedMessage},
		{"an unknown message type in the flight", ClientConfig{}, flight{arrange: func(m []record.Message) []record.Message {
			return append([]record.Message{{Type: 99, Body: []byte{1}}}, m...)
		}}, record.UnexpectedMessage},
		{"an extension nobody asked for", ClientConfig{}, flight{extensions: []handshake.Extension{handshake.EmptyExtension(handshake.ExtRecordSizeLimit)}}, record.UnsupportedExtension},
		{"an ALPN selection nobody asked for", ClientConfig{}, flight{extensions: []handshake.Extension{handshake.SelectedALPNExtension("h2")}}, record.UnsupportedExtension},
		{"an ALPN selection that was not offered", ClientConfig{ALPN: []string{"http/1.1"}}, flight{extensions: []handshake.Extension{handshake.SelectedALPNExtension("h2")}}, record.IllegalParameter},
		{"a certificate with an extension nobody asked for", ClientConfig{}, flight{chain: func(c *handshake.Certificate) {
			c.Chain[0].Extensions = []handshake.Extension{{Type: handshake.ExtStatusRequest, Data: []byte{1, 0, 0, 0}}}
		}}, record.UnsupportedExtension},
		{"an empty certificate list", ClientConfig{}, flight{chain: func(c *handshake.Certificate) { c.Chain = nil }}, record.DecodeError},
		{"a request context from a server", ClientConfig{}, flight{chain: func(c *handshake.Certificate) { c.Context = []byte{1} }}, record.IllegalParameter},
		{"a certificate that is not one", ClientConfig{}, flight{chain: func(c *handshake.Certificate) { c.Chain[0].DER = []byte("not DER") }}, record.BadCertificate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pipeConns(t)
			cfg := tc.client
			cfg.ServerName, cfg.Roots = "localhost", []*x509.Certificate{ca.Cert}
			cl := ClientConn(a, &cfg)
			hsErr := make(chan error, 1)
			go func() { hsErr <- cl.Handshake() }()
			s := newScriptedServer(t, b, id, nil)
			s.send(tc.f)
			rec, err := s.clientRecord()
			if err != nil || rec.Type != record.Alert {
				t.Fatalf("the client sent %v %v, want an alert", rec.Type, err)
			}
			if al, _ := record.ParseAlert(rec.Fragment); al == nil || al.Level != record.LevelFatal || al.Description != tc.want {
				t.Errorf("alert %+v, want fatal %s", al, tc.want)
			}
			if d, ok := alertOf(<-hsErr); !ok || d != tc.want {
				t.Errorf("the client's error carries alert %s", d)
			}
		})
	}
}

func TestClientAcceptsAFlightInAnyFragmentation(t *testing.T) {
	ca, ids := testPKI(t)
	for _, chunk := range []int{1, 2, 7, 100, 1000} {
		a, b := pipeConns(t)
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- cl.Handshake() }()
		s := newScriptedServer(t, b, ids[certs.ECDSAP256], nil)
		go s.send(flight{chunk: chunk})
		rec, err := s.clientRecord()
		if err != nil || rec.Type != record.Handshake || len(rec.Fragment) != 36 || rec.Fragment[0] != byte(record.Finished) {
			t.Fatalf("chunk %d: the client sent %v %v", chunk, rec.Type, err)
		}
		if err := <-hsErr; err != nil {
			t.Errorf("chunk %d: %v", chunk, err)
		}
	}
}

func TestClientWhenTheServerBreaksOffOrSpeaksOutOfTurn(t *testing.T) {
	ca, ids := testPKI(t)
	id := ids[certs.ECDSAP256]
	setup := func(t *testing.T) (*Conn, chan error, net.Conn, *scriptedServer) {
		a, b := pipeConns(t)
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- cl.Handshake() }()
		return cl, hsErr, b, nil
	}
	t.Run("hangs up before the ServerHello", func(t *testing.T) {
		_, hsErr, b, _ := setup(t)
		readN(t, b, 5)
		b.Close()
		err := <-hsErr
		if err == nil {
			t.Fatal("no error")
		}
		if _, ok := alertOf(err); ok {
			t.Errorf("a vanished server is not a protocol fault: %v", err)
		}
	})
	t.Run("hangs up in the middle of the flight", func(t *testing.T) {
		a, b := pipeConns(t)
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- cl.Handshake() }()
		s := newScriptedServer(t, b, id, nil)
		_ = s
		// Part of a record, then nothing.
		go func() {
			b.Write([]byte{23, 3, 3, 0x02, 0x00, 1, 2, 3})
			b.Close()
		}()
		err := <-hsErr
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%v", err)
		}
	})
	t.Run("answers with an alert", func(t *testing.T) {
		_, hsErr, b, _ := setup(t)
		readN(t, b, 5)
		go io.Copy(io.Discard, b)
		time.Sleep(10 * time.Millisecond)
		go b.Write(alertRecord(record.LevelFatal, record.HandshakeFailure))
		var ae *record.AlertError
		if err := <-hsErr; !errors.As(err, &ae) || ae.Description != record.HandshakeFailure {
			t.Errorf("%v", err)
		}
	})
	t.Run("sends a plaintext flight where a protected one is due", func(t *testing.T) {
		a, b := pipeConns(t)
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- cl.Handshake() }()
		s := newScriptedServer(t, b, id, nil)
		s.wr.Protect(nil)
		go io.Copy(io.Discard, b)
		go s.wr.Write(record.Handshake, record.Message{Type: record.EncryptedExtensions, Body: []byte{0, 0}}.Marshal())
		if d, ok := alertOf(<-hsErr); !ok || d != record.UnexpectedMessage {
			t.Errorf("alert %s", d)
		}
	})
	t.Run("sends application data before its flight", func(t *testing.T) {
		a, b := pipeConns(t)
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- cl.Handshake() }()
		s := newScriptedServer(t, b, id, nil)
		go io.Copy(io.Discard, b)
		go s.wr.Write(record.ApplicationData, []byte("early"))
		if d, ok := alertOf(<-hsErr); !ok || d != record.UnexpectedMessage {
			t.Errorf("alert %s", d)
		}
	})
	t.Run("sends something that is not TLS", func(t *testing.T) {
		_, hsErr, b, _ := setup(t)
		readN(t, b, 5)
		go io.Copy(io.Discard, b)
		go b.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		if err := <-hsErr; err == nil {
			t.Error("no error")
		}
	})
}

// Whatever a server sends back, the client ends the handshake with an error:
// it does not panic, hang or accept bytes it cannot have authenticated.
func FuzzClientHandshakeAgainstAnyServer(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{22, 3, 3, 0, 4, 2, 0, 0, 0})
	f.Add([]byte{22, 3, 3, 0, 0})
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})
	f.Add(bytes.Repeat([]byte{0xff}, 200))
	f.Fuzz(func(t *testing.T, fromServer []byte) {
		conn := &scriptedConn{r: bytes.NewReader(fromServer)}
		cl := ClientConn(conn, &ClientConfig{ServerName: "localhost", InsecureSkipVerify: true})
		if err := cl.Handshake(); err == nil {
			t.Fatalf("a handshake completed from %x", fromServer)
		}
	})
}

func alertRecord(level record.AlertLevel, d record.AlertDescription) []byte {
	return []byte{byte(record.Alert), 3, 3, 0, 2, byte(level), byte(d)}
}

func TestClientSendsTheCompatibilityRecordOnlyInCompatibilityMode(t *testing.T) {
	ca, ids := testPKI(t)
	for _, withSessionID := range []bool{true, false} {
		a, b := pipeConns(t)
		cfg := &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}}
		cl, err := NewClient(*cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !withSessionID {
			cl.Hello.SessionID = nil
			msg, _ := cl.Hello.Message()
			cl.raw = msg.Raw
		}
		cfg.preset = cl
		conn := ClientConn(a, cfg)
		hsErr := make(chan error, 1)
		go func() { hsErr <- conn.Handshake() }()
		s := newScriptedServer(t, b, ids[certs.ECDSAP256], nil)
		go s.send(flight{})
		first, err := s.rd.Read()
		if err != nil {
			t.Fatal(err)
		}
		if withSessionID != (first.Type == record.ChangeCipherSpec) {
			t.Errorf("session id %v: the client's first record after the hello is %s", withSessionID, first.Type)
		}
		if withSessionID && (len(first.Fragment) != 1 || first.Fragment[0] != 1) {
			t.Errorf("the compatibility record is %x", first.Fragment)
		}
		go io.Copy(io.Discard, b) // the rest of the client's flight
		if err := <-hsErr; err != nil {
			t.Fatal(err)
		}
	}
}
