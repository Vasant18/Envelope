package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/tls13"
)

func startServe(t *testing.T) (base string, ca *certs.CA, log *safeBuffer, stop func()) {
	t.Helper()
	ca, err := certs.NewCA("test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id, err := ca.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log = &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- serveTLS(ln, &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}}, log, 3*time.Second)
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	stop = func() {
		ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serveTLS: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("serveTLS did not return after its listener closed")
		}
	}
	return "https://localhost:" + port, ca, log, stop
}

func TestServeAnswersOverTLS13(t *testing.T) {
	base, ca, log, stop := startServe(t)
	defer stop()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}},
	}}

	get := func(path string) (int, string) {
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := get("/")
	if code != 200 || !strings.Contains(body, "Hello from Envelope") || !strings.Contains(body, "TLS_AES_128_GCM_SHA256") ||
		!strings.Contains(body, `server_name          "localhost"`) || !strings.Contains(body, `application protocol "http/1.1"`) {
		t.Errorf("%d\n%s", code, body)
	}
	if code, _ := get("/nothing"); code != 404 {
		t.Errorf("/nothing: %d", code)
	}
	if code, body := get("/big?n=300000"); code != 200 || len(body) != 300000 || body[:16] != "0123456789abcdef" {
		t.Errorf("/big: %d, %d bytes", code, len(body))
	}
	if code, body := get("/big?n=0"); code != 200 || body != "" {
		t.Errorf("/big?n=0: %d %q", code, body)
	}
	for _, bad := range []string{"/big?n=-1", "/big?n=abc", fmt.Sprintf("/big?n=%d", maxBig+1)} {
		if code, _ := get(bad); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	if code, _ := get("/echo"); code != 405 {
		t.Errorf("GET /echo: %d", code)
	}
	upload := bytes.Repeat([]byte("echo me "), 100000)
	resp, err := client.Post(base+"/echo", "text/plain", bytes.NewReader(upload))
	if err != nil {
		t.Fatal(err)
	}
	back, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(back, upload) {
		t.Errorf("echoed %d of %d bytes", len(back), len(upload))
	}

	if out := log.String(); !strings.Contains(out, "TLS 1.3  TLS_AES_128_GCM_SHA256") || !strings.Contains(out, `server_name="localhost"`) {
		t.Errorf("the log:\n%s", out)
	}
}

func TestServeLogsFailedHandshakesAndKeepsServing(t *testing.T) {
	base, ca, log, stop := startServe(t)
	defer stop()

	// A client that does not trust the CA abandons the handshake.
	if _, err := tls.Dial("tcp", strings.TrimPrefix(base, "https://"), &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13, RootCAs: x509PoolEmpty()}); err == nil {
		t.Fatal("a client with no trust anchor connected")
	}
	// A client that does not speak TLS at all.
	raw, err := net.Dial("tcp", strings.TrimPrefix(base, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	raw.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	raw.Close()
	// A client that connects and says nothing, until the handshake timeout.
	idle, err := net.Dial("tcp", strings.TrimPrefix(base, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		out := log.String()
		if strings.Count(out, "handshake failed") >= 3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	out := log.String()
	for _, want := range []string{"handshake failed: tls: peer sent fatal alert", "plain HTTP", "i/o timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %q:\n%s", want, out)
		}
	}

	// The server is unharmed.
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13}}}
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestServeFlags(t *testing.T) {
	if got, err := parseSuites("chacha, aes128"); err != nil || len(got) != 2 || got[0] != tls13.TLSCHACHA20POLY1305SHA256 || got[1] != tls13.TLSAES128GCMSHA256 {
		t.Errorf("%x %v", got, err)
	}
	if _, err := parseSuites("aes128,rc4"); err == nil {
		t.Error("an unknown suite was accepted")
	}
	if got, err := parseGroups("p256,x25519"); err != nil || len(got) != 2 || got[0] != 0x0017 || got[1] != 0x001d {
		t.Errorf("%x %v", got, err)
	}
	if _, err := parseGroups("x448"); err == nil {
		t.Error("an unknown group was accepted")
	}
	if err := runServe(nil); err == nil || !strings.Contains(err.Error(), "envelope ca") {
		t.Errorf("no flags: %v", err)
	}
	if err := runServe([]string{"-cert", "/nonexistent.pem", "-key", "/nonexistent.key"}); err == nil {
		t.Error("missing certificate files were accepted")
	}
}

func x509PoolEmpty() *x509.CertPool { return x509.NewCertPool() }
