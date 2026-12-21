package tls13

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// Our client and server, when the client's first share is not for the group
// the server wants: the server asks again, the client answers, and the two
// derive the same keys from a transcript that holds a message_hash.
func TestOurClientAndServerThroughAHelloRetryRequest(t *testing.T) {
	ca, ids := testPKI(t)
	for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
		for _, c := range []struct{ client, server []uint16 }{
			{[]uint16{handshake.GroupX25519, handshake.GroupSecp256r1}, []uint16{handshake.GroupSecp256r1}},
			{[]uint16{handshake.GroupSecp256r1, handshake.GroupX25519}, []uint16{handshake.GroupX25519}},
		} {
			t.Run(fmt.Sprintf("%s/first share %s, server wants %s", suiteName(suite), handshake.GroupName(c.client[0]), handshake.GroupName(c.server[0])), func(t *testing.T) {
				var clientLog, serverLog bytes.Buffer
				client, server, cerr, serr := tcpPair(t,
					&ServerConfig{Identity: ids[certs.ECDSAP256], Groups: c.server, CipherSuites: []uint16{suite}, KeyLog: newLog(&serverLog)},
					&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: c.client, CipherSuites: []uint16{suite}, KeyLog: newLog(&clientLog)})
				if cerr != nil || serr != nil {
					t.Fatalf("client: %v, server: %v", cerr, serr)
				}
				cs, ss := client.ConnectionState(), server.ConnectionState()
				if !cs.HelloRetryRequest || !ss.HelloRetryRequest || cs.Group != c.server[0] || ss.Group != c.server[0] || cs.CipherSuite != suite {
					t.Errorf("client %+v\nserver %+v", cs, ss)
				}
				// Both sides logged the same four secrets, so the transcripts agree.
				if clientLog.String() != serverLog.String() || strings.Count(clientLog.String(), "\n") != 4 {
					t.Errorf("client log:\n%s\nserver log:\n%s", clientLog.String(), serverLog.String())
				}
				msg := bytes.Repeat([]byte("after the retry. "), 3000)
				go func() { client.Write(msg); client.CloseWrite() }()
				if got, err := io.ReadAll(server); err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("%d of %d bytes: %v", len(got), len(msg), err)
				}
			})
		}
	}
}

// tcpPair runs a client and a server over a loopback connection, which has
// the buffering a pipe lacks: after a HelloRetryRequest both ends write before
// either reads.
func tcpPair(t *testing.T, scfg *ServerConfig, ccfg *ClientConfig) (client, server *Conn, cerr, serr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	cRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sRaw := <-accepted
	if sRaw == nil {
		t.Fatal("no connection accepted")
	}
	deadline := time.Now().Add(15 * time.Second)
	cRaw.SetDeadline(deadline)
	sRaw.SetDeadline(deadline)
	t.Cleanup(func() { cRaw.Close(); sRaw.Close() })
	client, server = ClientConn(cRaw, ccfg), Server(sRaw, scfg)
	sd := make(chan error, 1)
	go func() {
		err := server.Handshake()
		if err != nil {
			sRaw.Close()
		}
		sd <- err
	}()
	cerr = client.Handshake()
	if cerr != nil {
		cRaw.Close()
	}
	return client, server, cerr, <-sd
}

func TestNoRetryWhenTheFirstShareIsAcceptable(t *testing.T) {
	ca, ids := testPKI(t)
	client, server, cerr, serr := tcpPair(t, &ServerConfig{Identity: ids[certs.ECDSAP256]}, clientCfg(ca))
	if cerr != nil || serr != nil || client.ConnectionState().HelloRetryRequest || server.ConnectionState().HelloRetryRequest {
		t.Fatalf("%v %v", cerr, serr)
	}
}

func clientCfg(ca *certs.CA) *ClientConfig {
	return &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}}
}

func TestNoGroupInCommonStillEndsWithHandshakeFailure(t *testing.T) {
	ca, ids := testPKI(t)
	// The server has P-256 only and the client offers x25519 only: no request
	// can help.
	_, _, cerr, serr := tcpPair(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}},
		&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519}})
	if d, ok := alertOf(serr); !ok || d != record.HandshakeFailure || cerr == nil {
		t.Errorf("server %v, client %v", serr, cerr)
	}
}

// Go's TLS 1.3 server asks for P-256 and our client, whose first share is
// x25519, answers.
func TestOurClientAnswersGoServersRetryRequest(t *testing.T) {
	ca, ids := testPKI(t)
	addr, states, errs := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256}})
	var log bytes.Buffer
	c := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}, KeyLog: newLog(&log)})
	if err := c.Handshake(); err != nil {
		select {
		case e := <-errs:
			t.Fatalf("client: %v; Go server: %v", err, e)
		default:
			t.Fatal(err)
		}
	}
	if st := c.ConnectionState(); !st.HelloRetryRequest || st.Group != handshake.GroupSecp256r1 {
		t.Errorf("%+v", st)
	}
	echoRoundTrip(t, c, 40000)
	if gs := <-states; !gs.HelloRetryRequest {
		t.Error("the Go server did not send a HelloRetryRequest")
	}
}

// Go's client, whose first share is x25519, against our server that wants P-256.
func TestGoClientAnswersOurRetryRequest(t *testing.T) {
	ca, ids := testPKI(t)
	var serverLog bytes.Buffer
	addr, results := echoServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}, KeyLog: newLog(&serverLog)})
	var goLog bytes.Buffer
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, KeyLogWriter: &goLog})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if st := conn.ConnectionState(); !st.HelloRetryRequest || st.CurveID != tls.CurveP256 {
		t.Errorf("Go's view: retry %v, curve %v", st.HelloRetryRequest, st.CurveID)
	}
	msg := bytes.Repeat([]byte("retry "), 5000)
	go func() { conn.Write(msg); conn.CloseWrite() }()
	if back, err := io.ReadAll(conn); err != nil || !bytes.Equal(back, msg) {
		t.Fatalf("%d of %d bytes: %v", len(back), len(msg), err)
	}
	if r := nextResult(t, results); r.err != nil || !r.state.HelloRetryRequest {
		t.Errorf("%+v", r)
	}
	// Go's handshake secrets are ours: the transcript with message_hash agrees.
	for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
		if strings.HasPrefix(line, "CLIENT_HANDSHAKE_TRAFFIC_SECRET") || strings.HasPrefix(line, "SERVER_HANDSHAKE_TRAFFIC_SECRET") {
			if !strings.Contains(goLog.String(), line) {
				t.Errorf("Go did not derive %s", line)
			}
		}
	}
}

// OpenSSL, both ways, with its key log compared to ours.
func TestOpenSSLThroughAHelloRetryRequest(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	dir := t.TempDir()
	if err := certs.WriteFiles(dir, ca, ids[certs.ECDSAP256]); err != nil {
		t.Fatal(err)
	}

	t.Run("our client, OpenSSL's server asks for P-256", func(t *testing.T) {
		port := freePort(t)
		theirLog := filepath.Join(dir, "s_server.keys")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, openssl, "s_server", "-accept", "127.0.0.1:"+port, "-cert", filepath.Join(dir, "server.pem"), "-key", filepath.Join(dir, "server.key"),
			"-tls1_3", "-www", "-quiet", "-groups", "P-256", "-keylogfile", theirLog)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); cmd.Wait() }()
		for i := 0; i < 50; i++ {
			if c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 200*time.Millisecond); err == nil {
				c.Close()
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		var ours bytes.Buffer
		c := dialOurs(t, "127.0.0.1:"+port, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert},
			Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}, KeyLog: newLog(&ours)})
		c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		page, err := io.ReadAll(c)
		if err != nil || !strings.HasPrefix(string(page), "HTTP/1.0 200") {
			t.Fatalf("%v %.200s", err, page)
		}
		if st := c.ConnectionState(); !st.HelloRetryRequest || st.Group != handshake.GroupSecp256r1 {
			t.Errorf("%+v", st)
		}
		time.Sleep(200 * time.Millisecond)
		theirs, _ := os.ReadFile(theirLog)
		for _, line := range strings.Split(strings.TrimSpace(ours.String()), "\n") {
			if !strings.Contains(string(theirs), line) {
				t.Errorf("OpenSSL did not derive %s", line)
			}
		}
	})

	t.Run("OpenSSL's client, our server wants P-256", func(t *testing.T) {
		var serverLog bytes.Buffer
		addr, results := lineServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}, KeyLog: newLog(&serverLog)})
		theirLog := filepath.Join(dir, "s_client.keys")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", addr, "-servername", "localhost", "-CAfile", filepath.Join(dir, "ca.pem"),
			"-verify_return_error", "-tls1_3", "-groups", "X25519:P-256", "-keylogfile", theirLog, "-quiet")
		cmd.Stdin = strings.NewReader("after the retry\nbye\n")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "echo: after the retry") {
			t.Fatalf("%v\n%s", err, out)
		}
		r := nextResult(t, results)
		if r.err != nil || !r.state.HelloRetryRequest || r.state.Group != handshake.GroupSecp256r1 {
			t.Errorf("%+v", r)
		}
		theirs, _ := os.ReadFile(theirLog)
		for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
			if !strings.Contains(string(theirs), line) {
				t.Errorf("OpenSSL did not derive %s", line)
			}
		}
	})
}

// scriptedHRRServer sends a HelloRetryRequest built by a test, then reports
// what the client did next.
func scriptedRetry(t *testing.T, ccfg *ClientConfig, build func(ch *handshake.ClientHello, hrr *handshake.ServerHello)) (clientErr error, alert record.AlertDescription, gotAlert bool) {
	t.Helper()
	a, b := pipeConns(t)
	cl := ClientConn(a, ccfg)
	done := make(chan error, 1)
	go func() { done <- cl.Handshake() }()
	rd := record.NewReader(b)
	msg, err := record.NewMessageReader(rd).Next()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := handshake.ParseClientHello(msg.Body)
	if err != nil {
		t.Fatal(err)
	}
	hrr := &handshake.ServerHello{
		LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: ch.SessionID, CipherSuite: TLSAES128GCMSHA256,
		Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupSecp256r1)},
	}
	build(ch, hrr)
	m, err := hrr.Message()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.NewMessageWriter(record.NewWriter(b)).Write(m); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan record.AlertDescription, 1)
	go func() { // whatever the client sends next
		for {
			rec, err := rd.Read()
			if err != nil {
				return
			}
			if rec.Type == record.Alert {
				if al, err := record.ParseAlert(rec.Fragment); err == nil {
					alerts <- al.Description
				}
				return
			}
		}
	}()
	clientErr = <-done
	select {
	case alert = <-alerts:
		gotAlert = true
	case <-time.After(time.Second):
	}
	return
}

func TestClientRefusesABadHelloRetryRequest(t *testing.T) {
	ca, _ := testPKI(t)
	cfg := func() *ClientConfig {
		return &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}}
	}
	cases := []struct {
		name  string
		build func(ch *handshake.ClientHello, hrr *handshake.ServerHello)
		want  record.AlertDescription
	}{
		{"it asks for the group already sent", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) {
			hrr.Extensions[1] = handshake.RetryKeyShareExtension(handshake.GroupX25519)
		}, record.IllegalParameter},
		{"it asks for a group that was not offered", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) {
			hrr.Extensions[1] = handshake.RetryKeyShareExtension(handshake.GroupSecp384r1)
		}, record.IllegalParameter},
		{"it changes nothing", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) { hrr.Extensions = hrr.Extensions[:1] }, record.IllegalParameter},
		{"it chooses a cipher suite that was not offered", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) { hrr.CipherSuite = 0xc02f }, record.IllegalParameter},
		{"it does not echo the session id", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) { hrr.SessionID = []byte{1} }, record.IllegalParameter},
		{"it selects another version", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) {
			hrr.Extensions[0] = handshake.SelectedVersionExtension(handshake.VersionTLS12)
		}, record.IllegalParameter},
		{"it carries an extension nobody asked for", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) {
			hrr.Extensions = append(hrr.Extensions, handshake.EmptyExtension(handshake.ExtRecordSizeLimit))
		}, record.UnsupportedExtension},
		{"it has no version at all", func(ch *handshake.ClientHello, hrr *handshake.ServerHello) {
			hrr.Extensions = hrr.Extensions[1:]
		}, record.IllegalParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cerr, alert, got := scriptedRetry(t, cfg(), tc.build)
			if d, ok := alertOf(cerr); !ok || d != tc.want {
				t.Errorf("the client's error: %v, want alert %s", cerr, tc.want)
			}
			if !got || alert != tc.want {
				t.Errorf("the client sent %v %v", alert, got)
			}
		})
	}
}

func TestClientEchoesACookie(t *testing.T) {
	ca, _ := testPKI(t)
	a, b := pipeConns(t)
	cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
	done := make(chan error, 1)
	go func() { done <- cl.Handshake() }()

	// A server that asks for a retry with a cookie and checks it comes back,
	// then goes on with the real handshake.
	rd, wr := record.NewReader(b), record.NewWriter(b)
	msgs := record.NewMessageReader(rd)
	msg, err := msgs.Next()
	if err != nil {
		t.Fatal(err)
	}
	ch1, _ := handshake.ParseClientHello(msg.Body)
	cookie := bytes.Repeat([]byte{0xc0}, 40)
	hrr := &handshake.ServerHello{
		LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: ch1.SessionID, CipherSuite: TLSAES128GCMSHA256,
		Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupSecp256r1), handshake.CookieExtension(cookie)},
	}
	hm, _ := hrr.Message()
	if err := record.NewMessageWriter(wr).Write(hm); err != nil {
		t.Fatal(err)
	}
	msgs.AllowCompatCCS = true
	msg2, err := msgs.Next()
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := handshake.ParseClientHello(msg2.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ch2.Cookie, cookie) {
		t.Fatalf("the cookie came back as %x", ch2.Cookie)
	}
	if err := checkRetriedHello(ch1, ch2, handshake.GroupSecp256r1, cookie); err != nil {
		t.Errorf("the second hello fails the server's check: %v", err)
	}
	b.Close() // the rest of the handshake is not the point here
	if err := <-done; err == nil {
		t.Error("a handshake completed with no ServerHello")
	}
}

// A client that answers a request badly, and a client that never answers.
func TestServerRefusesABadSecondClientHello(t *testing.T) {
	_, ids := testPKI(t)
	cases := []struct {
		name   string
		mutate func(first, second *handshake.ClientHello)
		want   record.AlertDescription
	}{
		{"a different random", func(f, s *handshake.ClientHello) { s.Random[0] ^= 1 }, record.IllegalParameter},
		{"a different session id", func(f, s *handshake.ClientHello) { s.SessionID = bytes.Repeat([]byte{9}, 32) }, record.IllegalParameter},
		{"fewer cipher suites", func(f, s *handshake.ClientHello) { s.CipherSuites = s.CipherSuites[:1] }, record.IllegalParameter},
		{"the same key share as before", func(f, s *handshake.ClientHello) { s.Extensions = replaceKeyShare(s.Extensions, f.KeyShares[0]) }, record.IllegalParameter},
		{"two key shares", func(f, s *handshake.ClientHello) {
			s.Extensions = replace(s.Extensions, handshake.KeyShareExtension(s.KeyShares[0], f.KeyShares[0]))
		}, record.IllegalParameter},
		{"a changed extension", func(f, s *handshake.ClientHello) {
			s.Extensions = replace(s.Extensions, handshake.SupportedGroupsExtension(handshake.GroupSecp256r1))
		}, record.IllegalParameter},
		{"a dropped extension", func(f, s *handshake.ClientHello) {
			s.Extensions = without(s.Extensions, handshake.ExtSignatureAlgorithms)
		}, record.IllegalParameter},
		{"a new extension", func(f, s *handshake.ClientHello) {
			s.Extensions = append(s.Extensions, handshake.EmptyExtension(handshake.ExtPostHandshakeAuth))
		}, record.IllegalParameter},
		{"a cookie nobody sent", func(f, s *handshake.ClientHello) {
			s.Extensions = append(s.Extensions, handshake.CookieExtension([]byte("unasked")))
		}, record.IllegalParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}})
			go io.Copy(io.Discard, client) // the server's request and alert
			// The first hello: an x25519 share, as a client that does not know
			// the server wants P-256.
			c1, err := NewClient(ClientConfig{ServerName: "localhost", Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write(helloBytes(t, c1.Hello)); err != nil {
				t.Fatal(err)
			}
			// The second hello a client would send, changed.
			hrr := &handshake.ServerHello{LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: c1.Hello.SessionID, CipherSuite: TLSAES128GCMSHA256,
				Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupSecp256r1)}}
			hm, err := hrr.Message()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := handshake.ParseServerHello(hm.Body)
			if err != nil {
				t.Fatal(err)
			}
			c2, err := c1.Retry(parsed)
			if err != nil {
				t.Fatal(err)
			}
			second := *c2.Hello
			tc.mutate(c1.Hello, &second)
			if _, err := client.Write(helloBytes(t, &second)); err != nil {
				t.Fatal(err)
			}
			if d, ok := alertOf(result(t, done)); !ok || d != tc.want {
				t.Errorf("the server refused with %v (%v), want %s", d, ok, tc.want)
			}
		})
	}

	t.Run("the client never answers", func(t *testing.T) {
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}})
		go io.Copy(io.Discard, client)
		c1, _ := NewClient(ClientConfig{ServerName: "localhost", Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
		client.Write(helloBytes(t, c1.Hello))
		time.Sleep(50 * time.Millisecond)
		client.Close()
		if err := result(t, done); err == nil {
			t.Error("a handshake completed with no second hello")
		}
	})
	t.Run("the client answers with another message", func(t *testing.T) {
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}})
		go io.Copy(io.Discard, client)
		c1, _ := NewClient(ClientConfig{ServerName: "localhost", Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
		client.Write(helloBytes(t, c1.Hello))
		w := record.NewWriter(client)
		w.Write(record.Handshake, record.Message{Type: record.Finished, Body: make([]byte, 32)}.Marshal())
		if d, ok := alertOf(result(t, done)); !ok || d != record.UnexpectedMessage {
			t.Errorf("alert %s", d)
		}
	})
	t.Run("the client asks again after a second request would be due", func(t *testing.T) {
		// A second hello that still lacks the share is not answered with a
		// second request.
		client, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}})
		go io.Copy(io.Discard, client)
		c1, _ := NewClient(ClientConfig{ServerName: "localhost", Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
		client.Write(helloBytes(t, c1.Hello))
		client.Write(helloBytes(t, c1.Hello)) // the same hello again
		if d, ok := alertOf(result(t, done)); !ok || d != record.IllegalParameter {
			t.Errorf("alert %s", d)
		}
	})
}

func replaceKeyShare(exts []handshake.Extension, ks handshake.KeyShare) []handshake.Extension {
	return replace(exts, handshake.KeyShareExtension(ks))
}

// recorder keeps what an end wrote, so a test can read it back as records.
type recorder struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recorder) types(t *testing.T) []record.ContentType {
	t.Helper()
	r.mu.Lock()
	data := append([]byte(nil), r.buf.Bytes()...)
	r.mu.Unlock()
	rd := record.NewReader(bytes.NewReader(data))
	var out []record.ContentType
	for {
		rec, err := rd.Read()
		if err != nil {
			return out
		}
		out = append(out, rec.Type)
	}
}

// One dummy change_cipher_spec per side for a whole handshake, retry or not,
// and each sent where a middlebox expects it.
func TestOneCompatibilityRecordPerSideAcrossARetry(t *testing.T) {
	ca, ids := testPKI(t)
	for _, retry := range []bool{false, true} {
		cRaw, sRaw := loopback(t)
		cRec, sRec := &recorder{Conn: cRaw}, &recorder{Conn: sRaw}
		groups := []uint16{handshake.GroupX25519}
		serverGroups := []uint16{handshake.GroupX25519}
		if retry {
			groups = []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}
			serverGroups = []uint16{handshake.GroupSecp256r1}
		}
		client := ClientConn(cRec, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: groups})
		server := Server(sRec, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: serverGroups})
		sd := make(chan error, 1)
		go func() { sd <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-sd; err != nil {
			t.Fatal(err)
		}
		H, C, A := record.Handshake, record.ChangeCipherSpec, record.ApplicationData
		wantClient := []record.ContentType{H, C, A}
		wantServer := []record.ContentType{H, C, A}
		if retry {
			// The client: hello, its dummy, the second hello, then Finished.
			wantClient = []record.ContentType{H, C, H, A}
			// The server: the request, its dummy, the real ServerHello, the encrypted flight.
			wantServer = []record.ContentType{H, C, H, A}
		}
		if got := cRec.types(t); !equalTypes(got, wantClient) {
			t.Errorf("retry %v: the client wrote %v, want %v", retry, got, wantClient)
		}
		if got := sRec.types(t); !equalTypes(got, wantServer) {
			t.Errorf("retry %v: the server wrote %v, want %v", retry, got, wantServer)
		}
	}
}

func equalTypes(a, b []record.ContentType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func loopback(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	deadline := time.Now().Add(15 * time.Second)
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// A server's second answer may not be another request, and may not change
// the cipher suite it chose.
func TestClientRefusesASecondRequestAndAChangedSuite(t *testing.T) {
	ca, ids := testPKI(t)
	run := func(t *testing.T, second func(real *handshake.ServerHello) *handshake.ServerHello) (error, error) {
		cRaw, sRaw := loopback(t)
		client := ClientConn(cRaw, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
		hsErr := make(chan error, 1)
		go func() { hsErr <- client.Handshake() }()

		// Play the server by hand: a request, then whatever `second` makes of
		// the real ServerHello for the second ClientHello.
		wr := record.NewWriter(sRaw)
		rd := record.NewReader(sRaw)
		msgs := record.NewMessageReader(rd)
		m1, err := msgs.Next()
		if err != nil {
			t.Fatal(err)
		}
		ch1, _ := handshake.ParseClientHello(m1.Body)
		hrr := &handshake.ServerHello{LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: ch1.SessionID, CipherSuite: TLSAES128GCMSHA256,
			Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupSecp256r1)}}
		hm, _ := hrr.Message()
		record.NewMessageWriter(wr).Write(hm)
		msgs.AllowCompatCCS = true
		m2, err := msgs.Next()
		if err != nil {
			t.Fatal(err)
		}
		ch2, _ := handshake.ParseClientHello(m2.Body)
		neg, err := Negotiate(ch2, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}})
		if err != nil {
			t.Fatal(err)
		}
		reply := second(neg.Hello)
		rm, err := reply.Message()
		if err != nil {
			t.Fatal(err)
		}
		record.NewMessageWriter(wr).Write(rm)
		go io.Copy(io.Discard, sRaw)
		return <-hsErr, nil
	}
	t.Run("a second request", func(t *testing.T) {
		cerr, _ := run(t, func(real *handshake.ServerHello) *handshake.ServerHello {
			return &handshake.ServerHello{LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: real.SessionID, CipherSuite: real.CipherSuite,
				Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupX25519)}}
		})
		if d, ok := alertOf(cerr); !ok || d != record.UnexpectedMessage {
			t.Errorf("%v", cerr)
		}
	})
	t.Run("a different cipher suite", func(t *testing.T) {
		cerr, _ := run(t, func(real *handshake.ServerHello) *handshake.ServerHello {
			changed := *real
			changed.CipherSuite = TLSAES256GCMSHA384
			return &changed
		})
		if d, ok := alertOf(cerr); !ok || d != record.IllegalParameter {
			t.Errorf("%v", cerr)
		}
	})
}
