package tls13

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/record"
)

// pair connects a client and a server over a pipe and runs both handshakes.
func pair(t *testing.T, scfg *ServerConfig, ccfg *ClientConfig) (client, server *Conn, cerr, serr error) {
	t.Helper()
	a, b := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	t.Cleanup(func() { a.Close(); b.Close() })
	client, server = ClientConn(a, ccfg), Server(b, scfg)
	sd := make(chan error, 1)
	go func() {
		err := server.Handshake()
		if err != nil {
			b.Close() // a failed side hangs up, as a real one would
		}
		sd <- err
	}()
	cerr = client.Handshake()
	if cerr != nil {
		a.Close() // a failed side hangs up, as a real one would
	}
	serr = <-sd
	return
}

func clientConfig(t *testing.T, name string) *ClientConfig {
	ca, _ := testPKI(t)
	return &ClientConfig{ServerName: name, Roots: []*x509.Certificate{ca.Cert}}
}

func TestOurClientAgainstOurServer(t *testing.T) {
	ca, ids := testPKI(t)
	for kind, id := range ids {
		for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
			for _, group := range []uint16{handshake.GroupX25519, handshake.GroupSecp256r1} {
				t.Run(fmt.Sprintf("%s/%s/%s", kind, suiteName(suite), handshake.GroupName(group)), func(t *testing.T) {
					client, server, cerr, serr := pair(t,
						&ServerConfig{Identity: id, CipherSuites: []uint16{suite}, Groups: []uint16{group}, ALPN: []string{"http/1.1"}},
						&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, CipherSuites: []uint16{suite}, Groups: []uint16{group}, ALPN: []string{"h2", "http/1.1"}})
					if cerr != nil || serr != nil {
						t.Fatalf("client: %v, server: %v", cerr, serr)
					}
					cs, ss := client.ConnectionState(), server.ConnectionState()
					if cs.CipherSuite != suite || cs.Group != group || cs.ALPN != "http/1.1" || cs.ServerName != "localhost" || cs.SignatureScheme != ss.SignatureScheme {
						t.Errorf("client state %+v", cs)
					}
					if ss.CipherSuite != suite || ss.ClientRandom != cs.ClientRandom || len(ss.PeerCertificates) != 0 {
						t.Errorf("server state %+v", ss)
					}
					if len(cs.PeerCertificates) != 1 || len(cs.VerifiedChain) != 2 || cs.VerifiedChain[1].Subject.CommonName != ca.Cert.Subject.CommonName {
						t.Errorf("chains: %d sent, %d verified", len(cs.PeerCertificates), len(cs.VerifiedChain))
					}

					msg := bytes.Repeat([]byte("both directions. "), 5000)
					go func() { client.Write(msg); client.CloseWrite() }()
					got, err := io.ReadAll(server)
					if err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("server read %d of %d bytes: %v", len(got), len(msg), err)
					}
					go func() { server.Write(got); server.CloseWrite() }()
					back, err := io.ReadAll(client)
					if err != nil || !bytes.Equal(back, msg) {
						t.Fatalf("client read %d of %d bytes: %v", len(back), len(msg), err)
					}
				})
			}
		}
	}
}

// RFC 8448's client and server, with our client in the client's place: given
// the RFC's ClientHello and key, it must write the RFC's client Finished and
// application data record for record, and read the RFC's server data after
// the ticket the RFC server sends first.
func TestClientReplaysRFC8448(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	chBody := tr.ClientHello[record.MessageHeaderLen:]
	hello, err := handshake.ParseClientHello(chBody)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := curves[handshake.GroupX25519].NewPrivateKey(tr.ClientX25519Private)
	if err != nil {
		t.Fatal(err)
	}
	certMsg, _ := handshake.ParseCertificate(tr.Certificate[record.MessageHeaderLen:])
	root, err := x509.ParseCertificate(certMsg.Chain[0].DER)
	if err != nil {
		t.Fatal(err)
	}
	var keylog bytes.Buffer
	cfg := &ClientConfig{
		ServerName: "server",
		Roots:      []*x509.Certificate{root},
		// The RFC's certificate has no subject alternative name, so the name
		// is not checked; the chain, signature and Finished still are.
		InsecureSkipVerify: true,
		Now:                func() time.Time { return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) },
		KeyLog:             newLog(&keylog),
		preset:             presetClient(hello, handshake.GroupX25519, priv, tr.ClientHello, newLog(&keylog)),
	}
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(10 * time.Second))
	b.SetDeadline(time.Now().Add(10 * time.Second))
	defer a.Close()
	defer b.Close()
	c := ClientConn(a, cfg)
	hsDone := make(chan error, 1)
	go func() { hsDone <- c.Handshake() }()

	// The RFC server's side of the conversation.
	if got := readN(t, b, len(tr.ClientHelloRecord)); !bytes.Equal(got, tr.ClientHelloRecord) {
		t.Fatalf("ClientHello record\n got %x\nwant %x", got, tr.ClientHelloRecord)
	}
	go b.Write(append(append([]byte(nil), tr.ServerHelloRecord...), tr.ServerFlightRecord...))
	if got := readN(t, b, len(tr.ClientFinishedRecord)); !bytes.Equal(got, tr.ClientFinishedRecord) {
		t.Fatalf("client Finished record\n got %x\nwant %x", got, tr.ClientFinishedRecord)
	}
	if err := <-hsDone; err != nil {
		t.Fatal(err)
	}
	// The RFC client sends its data; so does ours, and the record is the same.
	go c.Write(tr.ClientApplicationData)
	if got := readN(t, b, len(tr.ClientApplicationDataRecord)); !bytes.Equal(got, tr.ClientApplicationDataRecord) {
		t.Fatalf("application data record\n got %x\nwant %x", got, tr.ClientApplicationDataRecord)
	}
	// The server sends a ticket, which the client reads and drops, then data.
	go b.Write(append(append([]byte(nil), tr.NewSessionTicketRecord...), tr.ServerApplicationDataRecord...))
	got := make([]byte, 50)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, tr.ClientApplicationData) {
		t.Errorf("server data %x", got)
	}
	st := c.ConnectionState()
	if st.CipherSuite != TLSAES128GCMSHA256 || st.SignatureScheme != RSAPSSSHA256 || len(st.PeerCertificates) != 1 {
		t.Errorf("state %+v", st)
	}
	for _, label := range []string{"CLIENT_TRAFFIC_SECRET_0 ", "SERVER_TRAFFIC_SECRET_0 "} {
		if !bytes.Contains(keylog.Bytes(), []byte(label)) {
			t.Errorf("the key log lacks %s", label)
		}
	}
}

// With the roots set, the RFC's self-signed certificate is trusted as a root
// by identity, and the chain check runs on it.
func TestClientChecksTheRFC8448CertificateAgainstRoots(t *testing.T) {
	tr, _ := rfc8448.Load()
	certMsg, _ := handshake.ParseCertificate(tr.Certificate[record.MessageHeaderLen:])
	root, _ := x509.ParseCertificate(certMsg.Chain[0].DER)
	peer, verified, err := checkPeerChain(certMsg, []*x509.Certificate{root}, func() time.Time { return time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) }, x509.ExtKeyUsageServerAuth, "", false)
	if err != nil || len(peer) != 1 || len(verified) != 1 {
		t.Fatalf("%v", err)
	}
	// In 2026 it has expired; the alert says so.
	_, _, err = checkPeerChain(certMsg, []*x509.Certificate{root}, func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }, x509.ExtKeyUsageServerAuth, "", false)
	var ce *CertificateError
	if !errors.As(err, &ce) || ce.Alert != record.CertificateExpired {
		t.Errorf("%v", err)
	}
}

func TestClientRefusesAChainItShould(t *testing.T) {
	ca, _ := testPKI(t)
	other, _ := certs.NewCA("Someone else", time.Now())
	now := time.Now()
	past, _ := certs.NewCA("Past CA", now.AddDate(-1, 0, 0))
	expired, _ := past.IssueServer([]string{"localhost"}, certs.ECDSAP256, now.AddDate(-1, 0, 0), time.Hour)
	other2, _ := other.IssueServer([]string{"localhost"}, certs.ECDSAP256, now, time.Hour)
	good, _ := ca.IssueServer([]string{"localhost"}, certs.ECDSAP256, now, time.Hour)
	wrongName, _ := ca.IssueServer([]string{"elsewhere.test"}, certs.ECDSAP256, now, time.Hour)
	cases := []struct {
		name   string
		id     *certs.Identity
		roots  []*x509.Certificate
		host   string
		alert  record.AlertDescription
		serial string
	}{
		{"an unknown CA", other2, []*x509.Certificate{ca.Cert}, "localhost", record.UnknownCA, ""},
		{"an expired certificate", expired, []*x509.Certificate{past.Cert}, "localhost", record.CertificateExpired, ""},
		{"the wrong name", wrongName, []*x509.Certificate{ca.Cert}, "localhost", record.BadCertificate, ""},
		{"the right name, asked for by address", good, []*x509.Certificate{ca.Cert}, "127.0.0.2", record.BadCertificate, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, cerr, serr := pair(t, &ServerConfig{Identity: tc.id}, &ClientConfig{ServerName: tc.host, Roots: tc.roots})
			var ce *CertificateError
			if !errors.As(cerr, &ce) || ce.Alert != tc.alert {
				t.Fatalf("client: %v, want a certificate error with alert %s", cerr, tc.alert)
			}
			var vErr *certs.VerifyError
			if !errors.As(cerr, &vErr) {
				t.Errorf("the reason is lost: %v", cerr)
			}
			// The client's alert reaches the server under the handshake keys.
			var ae *record.AlertError
			if !errors.As(serr, &ae) || ae.Description != tc.alert || ae.Level != record.LevelFatal {
				t.Errorf("server: %v", serr)
			}
		})
	}
}

func TestClientNeedsRootsAndAName(t *testing.T) {
	ca, _ := testPKI(t)
	for name, cfg := range map[string]*ClientConfig{
		"no roots": {ServerName: "localhost"},
		"no name":  {Roots: []*x509.Certificate{ca.Cert}},
		"empty":    {},
	} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if err := ClientConn(a, cfg).Handshake(); err == nil {
			t.Errorf("%s: a handshake ran with nothing to check the server against", name)
		}
	}
	// Skipping the checks is a choice made out loud, and the handshake still works.
	_, ids := testPKI(t)
	client, _, cerr, serr := pair(t, &ServerConfig{Identity: ids[certs.ECDSAP256]}, &ClientConfig{InsecureSkipVerify: true})
	if cerr != nil || serr != nil {
		t.Fatalf("%v %v", cerr, serr)
	}
	if st := client.ConnectionState(); len(st.PeerCertificates) != 1 || len(st.VerifiedChain) != 0 {
		t.Errorf("an unverified chain is reported as verified: %+v", st)
	}
}

func TestServerNameIsNotSentForAnAddress(t *testing.T) {
	c, err := NewClient(ClientConfig{ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Hello.ServerName != "" || c.Hello.Has(handshake.ExtServerName) {
		t.Error("an address went out as a server name")
	}
	c, _ = NewClient(ClientConfig{ServerName: "example.com"})
	if c.Hello.ServerName != "example.com" {
		t.Error("a name did not")
	}
}

func TestTicketsAreReadAndIgnoredWithoutASessionCache(t *testing.T) {
	ca, ids := testPKI(t)
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(10 * time.Second))
	b.SetDeadline(time.Now().Add(10 * time.Second))
	defer a.Close()
	defer b.Close()
	client := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
	// The server side is driven by hand so that it can send a ticket.
	srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256]})
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	nst, err := (&handshake.NewSessionTicket{Lifetime: 3600, Nonce: []byte{0}, Ticket: bytes.Repeat([]byte{1}, 150)}).Message()
	if err != nil {
		t.Fatal(err)
	}
	ticket := nst.Raw
	go func() {
		// A ticket split over two records, then data.
		srv.wr.Write(record.Handshake, ticket[:90])
		srv.wr.Write(record.Handshake, ticket[90:])
		srv.Write([]byte("after the tickets"))
	}()
	buf := make([]byte, 17)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "after the tickets" {
		t.Fatalf("%q %v", buf, err)
	}
}

func TestClientPostHandshakeFaults(t *testing.T) {
	ca, ids := testPKI(t)
	for name, tc := range map[string]struct {
		send func(srv *Conn)
		want record.AlertDescription
	}{
		"a KeyUpdate with another message after it": {func(srv *Conn) {
			ku := record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal()
			srv.wr.Write(record.Handshake, append(ku, record.Message{Type: record.Finished, Body: make([]byte, 32)}.Marshal()...))
		}, record.UnexpectedMessage},
		"a Finished": {func(srv *Conn) {
			srv.wr.Write(record.Handshake, record.Message{Type: record.Finished, Body: make([]byte, 32)}.Marshal())
		}, record.UnexpectedMessage},
		"a message of a size nobody sends": {func(srv *Conn) {
			srv.wr.Write(record.Handshake, []byte{4, 0xff, 0xff, 0xff})
		}, record.IllegalParameter},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			a.SetDeadline(time.Now().Add(10 * time.Second))
			b.SetDeadline(time.Now().Add(10 * time.Second))
			defer a.Close()
			defer b.Close()
			client := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
			srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256]})
			done := make(chan error, 1)
			go func() { done <- srv.Handshake() }()
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			<-done
			alert := make(chan error, 1)
			go func() { // the client's alert
				_, err := srv.Read(make([]byte, 1))
				alert <- err
			}()
			go tc.send(srv)
			_, err := client.Read(make([]byte, 1))
			if d, ok := alertOf(err); !ok || d != tc.want {
				t.Fatalf("%v, want alert %s", err, tc.want)
			}
			var ae *record.AlertError
			if got := <-alert; !errors.As(got, &ae) || ae.Description != tc.want {
				t.Errorf("the server saw %v", got)
			}
		})
	}
}
