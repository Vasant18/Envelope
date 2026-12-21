package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

func startSniff(t *testing.T, save string, timeout time.Duration) (addr string, finish func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveSniff(ln, out, save, true, timeout) }()
	return ln.Addr().String(), func() string {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		ln.Close()
		return out.String()
	}
}

func helloRecords(t *testing.T, ch *handshake.ClientHello, fragment int) []byte {
	t.Helper()
	msg, err := ch.Message()
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	wr := record.NewWriter(&wire)
	wr.Version = record.VersionTLS10
	if fragment > 0 {
		wr.MaxFragment = fragment
	}
	if err := record.NewMessageWriter(wr).Write(msg); err != nil {
		t.Fatal(err)
	}
	return wire.Bytes()
}

func simpleHello(exts ...handshake.Extension) *handshake.ClientHello {
	return &handshake.ClientHello{
		LegacyVersion:      handshake.VersionTLS12,
		SessionID:          make([]byte, 32),
		CipherSuites:       []uint16{0x1301},
		CompressionMethods: []byte{0},
		Extensions:         exts,
	}
}

func TestSniffPrintsACapturedClientHello(t *testing.T) {
	in, err := os.Open(filepath.Join("..", "..", "testdata", "records", "openssl41-tls13-hybrid-client.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	got, err := readClientHello(in)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := printClientHello(&out, got); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ClientHello, 1488 bytes in 1 record (record version 0x0301)",
		"TLS_AES_256_GCM_SHA384 (0x1302)",
		`"localhost"`,
		"X25519MLKEM768 (0x11ec), 1216 bytes",
		"x25519 (0x001d), 32 bytes",
		"supported_versions (0x002b)",
		"JA4   t13d030900_55b375c5d22e_6bcdba30a371",
		"JA3   72dff24980bac4f0db31823a2487da96",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestSniffListenerAnswersAGoClient(t *testing.T) {
	addr, finish := startSniff(t, "", 5*time.Second)
	_, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName: "localhost",
		NextProtos: []string{"h2", "http/1.1"},
		RootCAs:    x509.NewCertPool(),
	})
	if err == nil || !strings.Contains(err.Error(), "handshake failure") {
		t.Fatalf("the client saw %v, want a handshake_failure alert", err)
	}
	out := finish()
	for _, want := range []string{"connection 1 from 127.0.0.1:", `"localhost"`, `"h2", "http/1.1"`, "TLS 1.3 (0x0304)", "JA4   t13d"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSniffNeverPrintsRawBytesFromTheNetwork(t *testing.T) {
	addr, finish := startSniff(t, "", 5*time.Second)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// ALPN names are arbitrary bytes, so a client may put terminal escape
	// sequences in them.
	c.Write(helloRecords(t, simpleHello(handshake.ALPNExtension("\x1b[2J\x1b]0;pwned\x07")), 0))
	io.Copy(io.Discard, c)
	out := finish()
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("output holds raw control bytes: %q", out)
	}
	if !strings.Contains(out, `\x1b[2J`) {
		t.Errorf("the escape bytes were dropped instead of shown quoted:\n%s", out)
	}
}

func TestSniffAlertsMatchTheFault(t *testing.T) {
	cases := []struct {
		name  string
		send  func(t *testing.T) []byte
		alert record.AlertDescription
		say   string
	}{
		{"extension sent twice", func(t *testing.T) []byte {
			return helloRecords(t, simpleHello(handshake.EmptyExtension(handshake.ExtSessionTicket), handshake.EmptyExtension(handshake.ExtSessionTicket)), 0)
		}, record.IllegalParameter, "session_ticket"},
		{"first message is not a ClientHello", func(t *testing.T) []byte {
			var b bytes.Buffer
			record.NewMessageWriter(record.NewWriter(&b)).Write(record.Message{Type: record.ServerHello, Body: make([]byte, 40)})
			return b.Bytes()
		}, record.UnexpectedMessage, "not a ClientHello"},
		{"truncated ClientHello", func(t *testing.T) []byte {
			var b bytes.Buffer
			record.NewMessageWriter(record.NewWriter(&b)).Write(record.Message{Type: record.ClientHello, Body: []byte{3, 3, 1, 2}})
			return b.Bytes()
		}, record.DecodeError, "ClientHello ends"},
		{"record over the plaintext limit", func(t *testing.T) []byte {
			return []byte{22, 3, 1, 0x40, 0x01}
		}, record.RecordOverflow, "exceeds the limit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, finish := startSniff(t, "", 5*time.Second)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write(c.send(t))
			reply := make([]byte, 7)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("no alert came back: %v", err)
			}
			if reply[0] != byte(record.Alert) || reply[5] != byte(record.LevelFatal) || reply[6] != byte(c.alert) {
				t.Errorf("reply % x, want a fatal %s alert", reply, c.alert)
			}
			if out := finish(); !strings.Contains(out, "not a usable ClientHello") || !strings.Contains(out, c.say) {
				t.Errorf("output lacks %q:\n%s", c.say, out)
			}
		})
	}
}

func TestSniffDoesNotAnswerPlainHTTPWithAnAlert(t *testing.T) {
	addr, finish := startSniff(t, "", 5*time.Second)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	reply, _ := io.ReadAll(conn)
	if len(reply) != 0 {
		t.Errorf("answered a non-TLS client with % x", reply)
	}
	if out := finish(); !strings.Contains(out, "plain HTTP request to a TLS port") {
		t.Errorf("output: %s", out)
	}
}

func TestSniffGivesUpOnASilentClient(t *testing.T) {
	addr, finish := startSniff(t, "", 150*time.Millisecond)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	io.Copy(io.Discard, conn) // returns when the sniffer hangs up
	if time.Since(start) > 3*time.Second {
		t.Fatal("the sniffer waited far past its timeout")
	}
	if out := finish(); !strings.Contains(out, "not a usable ClientHello") {
		t.Errorf("output: %s", out)
	}
}

func TestSniffReadsAClientHelloSplitAcrossRecords(t *testing.T) {
	dir := t.TempDir()
	addr, finish := startSniff(t, filepath.Join(dir, "hello"), 5*time.Second)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wire := helloRecords(t, simpleHello(handshake.ServerNameExtension("split.example"), handshake.PaddingExtension(500)), 100)
	conn.Write(wire)
	io.Copy(io.Discard, conn)
	out := finish()
	if !strings.Contains(out, `"split.example"`) || !strings.Contains(out, "in 7 records") {
		t.Errorf("output:\n%s", out)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "hello-1.bin"))
	if err != nil || !bytes.Equal(saved, wire) {
		t.Errorf("the saved bytes are not what the client sent (%v)", err)
	}
}
