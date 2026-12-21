package tls13

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
)

// Go's client resumes with the tickets our server hands out, and our server's
// key log matches Go's on the resumed connection.
func TestGoClientResumesWithOurServer(t *testing.T) {
	ca, ids := testPKI(t)
	var serverLog, goLog bytes.Buffer
	addr, results := echoServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}, KeyLog: newLog(&serverLog)})
	cfg := &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13,
		ClientSessionCache: tls.NewLRUClientSessionCache(4), KeyLogWriter: &goLog}
	for i, wantResumed := range []bool{false, true, true} {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		msg := []byte("round trip\n")
		conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%q %v", got, err)
		}
		if conn.ConnectionState().DidResume != wantResumed {
			t.Errorf("connection %d: Go says resumed = %v", i+1, !wantResumed)
		}
		conn.Close()
		r := nextResult(t, results)
		if r.state.Resumed != wantResumed {
			t.Errorf("connection %d: our server says resumed = %v (%v)", i+1, r.state.Resumed, r.err)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
		if !strings.Contains(goLog.String(), line) {
			t.Errorf("Go did not derive %s", line[:40])
		}
	}
}

// Our client resumes with the tickets Go's server sends.
func TestOurClientResumesWithGoServer(t *testing.T) {
	ca, ids := testPKI(t)
	addr, states, errs := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13})
	cache := NewSessionCache()
	for i, wantResumed := range []bool{false, true, true} {
		var log bytes.Buffer
		conn := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, SessionCache: cache, KeyLog: newLog(&log)})
		if err := conn.Handshake(); err != nil {
			select {
			case e := <-errs:
				t.Fatalf("connection %d: client %v, Go server %v", i+1, err, e)
			default:
				t.Fatalf("connection %d: %v", i+1, err)
			}
		}
		echoRoundTrip(t, conn, 5000)
		if conn.ConnectionState().Resumed != wantResumed {
			t.Errorf("connection %d: resumed = %v", i+1, !wantResumed)
		}
		if gs := <-states; gs.DidResume != wantResumed {
			t.Errorf("connection %d: Go's server says resumed = %v", i+1, gs.DidResume)
		}
	}
}

// OpenSSL's s_client saves its session to a file and a second run resumes it
// on our server, which sees a resumed connection.
func TestOpenSSLClientResumesWithOurServer(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	dir := t.TempDir()
	if err := certs.WriteFiles(dir, ca, ids[certs.ECDSAP256]); err != nil {
		t.Fatal(err)
	}
	addr, results := lineServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}})
	sess := filepath.Join(dir, "session.pem")
	run := func(extra ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		args := append([]string{"s_client", "-connect", addr, "-servername", "localhost", "-CAfile", filepath.Join(dir, "ca.pem"), "-verify_return_error", "-tls1_3"}, extra...)
		cmd := exec.CommandContext(ctx, openssl, args...)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			io.WriteString(stdin, "hello\n")
			time.Sleep(300 * time.Millisecond) // the ticket arrives while it waits
			io.WriteString(stdin, "bye\n")
			time.Sleep(200 * time.Millisecond)
			stdin.Close()
		}()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%.1500s", err, out)
		}
		return string(out)
	}
	if out := run("-sess_out", sess); !strings.Contains(out, "New, TLSv1.3") {
		t.Fatalf("the first run:\n%.1500s", out)
	}
	if r := nextResult(t, results); r.err != nil || r.state.Resumed {
		t.Fatalf("the first connection: %+v", r)
	}
	if out := run("-sess_in", sess); !strings.Contains(out, "Reused, TLSv1.3") {
		t.Fatalf("OpenSSL did not reuse the session:\n%.2500s", out)
	}
	if r := nextResult(t, results); r.err != nil || !r.state.Resumed {
		t.Errorf("the second connection: %+v", r)
	}
}

// Our client resumes with the tickets of OpenSSL's s_server.
func TestOurClientResumesWithOpenSSLServer(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	dir := t.TempDir()
	if err := certs.WriteFiles(dir, ca, ids[certs.ECDSAP256]); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_server", "-accept", "127.0.0.1:"+port, "-cert", filepath.Join(dir, "server.pem"), "-key", filepath.Join(dir, "server.key"),
		"-tls1_3", "-www", "-quiet")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	waitForPort(t, port)
	cache := NewSessionCache()
	for i, wantResumed := range []bool{false, true, true} {
		var log bytes.Buffer
		conn := dialOurs(t, "127.0.0.1:"+port, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, SessionCache: cache, KeyLog: newLog(&log)})
		conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		page, err := io.ReadAll(conn)
		if err != nil || !strings.HasPrefix(string(page), "HTTP/1.0 200") {
			t.Fatalf("connection %d: %v %.100s", i+1, err, page)
		}
		if conn.ConnectionState().Resumed != wantResumed {
			t.Errorf("connection %d: resumed = %v", i+1, !wantResumed)
		}
		conn.Close() // s_server serves one connection at a time and waits for this
	}
}
