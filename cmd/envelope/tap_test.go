package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/Envelope/record"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startTap relays one connection to target and returns the tap's address and
// a function that waits for it to finish and returns what it printed.
func startTap(t *testing.T, target, save string) (addr string, finish func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveTap(ln, target, &printer{w: out}, save, true) }()
	return ln.Addr().String(), func() string {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		ln.Close()
		return out.String()
	}
}

func trusting(srv *httptest.Server, version uint16) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: version, MaxVersion: version},
		DisableKeepAlives: true,
	}}
}

func hostPort(t *testing.T, url string) string {
	t.Helper()
	return strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
}

func TestTapShowsAGoTLS13Handshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello through the tap")
	}))
	defer srv.Close()
	dir := t.TempDir()
	addr, finish := startTap(t, hostPort(t, srv.URL), filepath.Join(dir, "cap"))

	resp, err := trusting(srv, tls.VersionTLS13).Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello through the tap" {
		t.Fatalf("the relay changed the response: %q", body)
	}
	out := finish()

	for _, want := range []string{
		"c→s #1  handshake          0x0301",
		"ClientHello(",
		"s→c #1  handshake          0x0303",
		"ServerHello(",
		"change_cipher_spec",
		"application_data",
		"[1] closed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// After the ServerHello nothing printed may be a plaintext handshake
	// message: TLS 1.3 encrypts the rest.
	for _, name := range []string{"EncryptedExtensions", "Certificate(", "CertificateVerify", "Finished"} {
		if strings.Contains(out, name) {
			t.Errorf("output names %s, which TLS 1.3 encrypts:\n%s", name, out)
		}
	}

	// The saved bytes are what crossed the wire: they parse as records, and
	// the counts match what the tap reported.
	for _, d := range []struct{ file, label string }{{"cap-1-c2s.bin", "c→s"}, {"cap-1-s2c.bin", "s→c"}} {
		b, err := os.ReadFile(filepath.Join(dir, d.file))
		if err != nil {
			t.Fatal(err)
		}
		rd := record.NewReader(bytes.NewReader(b))
		n := 0
		for {
			if _, err := rd.Read(); err != nil {
				if err != io.EOF {
					t.Fatalf("%s: %v", d.file, err)
				}
				break
			}
			n++
		}
		if want := fmt.Sprintf("[1] %s  %d records", d.label, n); !strings.Contains(out, want) {
			t.Errorf("%s holds %d records but the output lacks %q:\n%s", d.file, n, want, out)
		}
	}
}

func TestTapRelaysAndLabelsTLS12(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tls12")
	}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	addr, finish := startTap(t, hostPort(t, srv.URL), "")

	resp, err := trusting(srv, tls.VersionTLS12).Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	out := finish()

	// TLS 1.2 sends its Certificate in the clear, and the tap can name it.
	for _, want := range []string{"ServerHello(", "Certificate(", "ServerKeyExchange(", "ServerHelloDone(0)", "ClientKeyExchange("} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A tap must never break a connection it cannot parse.
func TestTapRelaysPlainHTTPAndSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "plain")
	}))
	defer srv.Close()
	addr, finish := startTap(t, hostPort(t, srv.URL), "")

	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain" {
		t.Fatalf("response %q", body)
	}
	out := finish()
	if !strings.Contains(out, "plain HTTP request to a TLS port") {
		t.Errorf("the tap did not say the client spoke plain HTTP:\n%s", out)
	}
}

func TestTapReportsAnUnreachableTarget(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := dead.Addr().String()
	dead.Close()

	addr, finish := startTap(t, target, "")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, c)
	c.Close()
	if out := finish(); !strings.Contains(out, "cannot reach") {
		t.Errorf("output: %s", out)
	}
}

func TestDescribe(t *testing.T) {
	ch := record.Message{Type: record.ClientHello, Body: make([]byte, 10)}.Marshal()
	cases := []struct {
		rec  record.Record
		want string
	}{
		{record.Record{Type: record.Handshake, Fragment: ch}, "ClientHello(10)"},
		{record.Record{Type: record.Handshake, Fragment: append(ch, ch...)}, "ClientHello(10), ClientHello(10)"},
		{record.Record{Type: record.Handshake, Fragment: ch[:8]}, "ClientHello starts here: 4 of 10 bytes"},
		{record.Record{Type: record.Handshake, Fragment: bytes.Repeat([]byte{0xee}, 40)}, "encrypted"},
		// Ciphertext that happens to begin with a real type byte and a
		// huge length is not a message start.
		{record.Record{Type: record.Handshake, Fragment: append([]byte{1, 0xe3, 0x4b, 0x23}, make([]byte, 36)...)}, "encrypted"},
		{record.Record{Type: record.ChangeCipherSpec, Fragment: []byte{1}}, "switch to encrypted records"},
		{record.Record{Type: record.ChangeCipherSpec, Fragment: []byte{7}}, "malformed"},
		{record.Record{Type: record.Alert, Fragment: record.MarshalAlert(record.LevelFatal, record.HandshakeFailure)}, "fatal handshake_failure"},
		{record.Record{Type: record.Alert, Fragment: make([]byte, 26)}, "encrypted alert"},
		{record.Record{Type: record.ApplicationData, Fragment: make([]byte, 30)}, "encrypted"},
	}
	for _, c := range cases {
		if got := describe(c.rec); !strings.Contains(got, c.want) {
			t.Errorf("%v: %q does not contain %q", c.rec.Type, got, c.want)
		}
	}
}
