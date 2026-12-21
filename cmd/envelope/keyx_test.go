package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/tls13"
)

var fullHex = regexp.MustCompile("[0-9a-f]{64}")

func startKeyx(t *testing.T, cfg *tls13.ServerConfig, reactionWait time.Duration) (addr string, finish func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveKeyx(ln, out, cfg, true, 5*time.Second, reactionWait) }()
	return ln.Addr().String(), func() string {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		ln.Close()
		return out.String()
	}
}

func TestKeyxDemoShowsBothSidesAgreeing(t *testing.T) {
	var out bytes.Buffer
	if err := keyxDemo(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Client -> server: ClientHello", "A = ", "Server -> client: ServerHello", "B = ", "equal: true"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("demo output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestKeyxListenerWithGoClient(t *testing.T) {
	addr, finish := startKeyx(t, &tls13.ServerConfig{}, 300*time.Millisecond)
	var keylog bytes.Buffer
	cl := tls.Client(mustDial(t, addr), &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13, KeyLogWriter: &keylog})
	if err := cl.Handshake(); err == nil {
		t.Fatal("a handshake with half a server succeeded")
	}
	out := finish()
	for _, want := range []string{
		"connection 1 from 127.0.0.1:",
		"client key shares X25519MLKEM768 (0x11ec), 1216-byte share; x25519 (0x001d), 32-byte share",
		"server chose     x25519 (0x001d), TLS_AES_128_GCM_SHA256 (0x1301)",
		"A (client share)", "B (server share)", "shared secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(keylog.String(), "SERVER_HANDSHAKE_TRAFFIC_SECRET") {
		t.Error("Go's client did not accept the ServerHello")
	}
	// The whole shared secret is a real client's: only its ends are printed.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "shared secret") && fullHex.MatchString(line) {
			t.Errorf("the shared secret is printed in full: %q", line)
		}
	}
}

func TestKeyxListenerRefusesWhatItCannotServe(t *testing.T) {
	// A server that only does P-256, a client that only sent x25519.
	addr, finish := startKeyx(t, &tls13.ServerConfig{Groups: []uint16{23}}, 300*time.Millisecond)
	conn := mustDial(t, addr)
	err := tls.Client(conn, &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("the client saw %v, want handshake_failure", err)
	}
	out := finish()
	if !strings.Contains(out, "refused:") || !strings.Contains(out, "sent a fatal handshake_failure alert") {
		t.Errorf("output:\n%s", out)
	}
}

func TestKeyxListenerRefusesTLS12(t *testing.T) {
	addr, finish := startKeyx(t, &tls13.ServerConfig{}, 300*time.Millisecond)
	err := tls.Client(mustDial(t, addr), &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool(), MaxVersion: tls.VersionTLS12}).Handshake()
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("the client saw %v, want protocol_version", err)
	}
	if out := finish(); !strings.Contains(out, "sent a fatal protocol_version alert") {
		t.Errorf("output:\n%s", out)
	}
}

func TestKeyxListenerSaysSoForPlainHTTP(t *testing.T) {
	addr, finish := startKeyx(t, &tls13.ServerConfig{}, 300*time.Millisecond)
	conn := mustDial(t, addr)
	conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	reply, _ := io.ReadAll(conn)
	if len(reply) != 0 {
		t.Errorf("answered a non-TLS client with % x", reply)
	}
	if out := finish(); !strings.Contains(out, "no ServerHello") || !strings.Contains(out, "plain HTTP request to a TLS port") {
		t.Errorf("output:\n%s", out)
	}
}

func mustDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}
