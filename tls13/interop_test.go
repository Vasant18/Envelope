package tls13

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// echoServer accepts connections on a loopback port and echoes each one back
// until the client finishes. It reports each connection's handshake and read
// result on the channel.
type echoResult struct {
	state ConnectionState
	err   error
}

func echoServer(t *testing.T, cfg *ServerConfig) (addr string, results chan echoResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	results = make(chan echoResult, 64)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				raw.SetDeadline(time.Now().Add(20 * time.Second))
				c := Server(raw, cfg)
				defer c.Close()
				if err := c.Handshake(); err != nil {
					results <- echoResult{err: err}
					return
				}
				_, err := io.Copy(c, c)
				results <- echoResult{state: c.ConnectionState(), err: err}
			}()
		}
	}()
	return ln.Addr().String(), results
}

func nextResult(t *testing.T, ch chan echoResult) echoResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("the server saw no connection end")
		return echoResult{}
	}
}

func goSuite(id uint16) uint16 { return id } // Go uses the same registry numbers

// Go's TLS 1.3 client against this server: every key kind, cipher suite and
// group. The client verifies the certificate chain and the name, so a
// completed handshake means the Certificate, the signature and Finished were
// all acceptable to an independent implementation.
func TestGoClientCompletesAHandshakeEverywhere(t *testing.T) {
	ca, ids := testPKI(t)
	groups := map[uint16]tls.CurveID{handshake.GroupX25519: tls.X25519, handshake.GroupSecp256r1: tls.CurveP256}
	for kind, id := range ids {
		for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
			for group, curve := range groups {
				name := fmt.Sprintf("%s/%s/%s", kind, suiteName(suite), handshake.GroupName(group))
				t.Run(name, func(t *testing.T) {
					addr, results := echoServer(t, &ServerConfig{Identity: id, CipherSuites: []uint16{suite}, Groups: []uint16{group}, ALPN: []string{"http/1.1"}})
					conn, err := tls.Dial("tcp", addr, &tls.Config{
						RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS13,
						CurvePreferences: []tls.CurveID{curve}, NextProtos: []string{"h2", "http/1.1"},
					})
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					st := conn.ConnectionState()
					if st.Version != tls.VersionTLS13 || st.CipherSuite != goSuite(suite) || st.NegotiatedProtocol != "http/1.1" || !st.HandshakeComplete {
						t.Errorf("client state %+v", st)
					}

					// Data both ways, larger than a record, then a clean close.
					msg := bytes.Repeat([]byte("0123456789abcdef"), 6000)
					go func() {
						conn.Write(msg)
						conn.CloseWrite()
					}()
					back, err := io.ReadAll(conn)
					if err != nil || !bytes.Equal(back, msg) {
						t.Fatalf("echoed %d of %d bytes: %v", len(back), len(msg), err)
					}
					r := nextResult(t, results)
					if r.err != nil {
						t.Errorf("the server's side ended with %v", r.err)
					}
					if r.state.CipherSuite != suite || r.state.Group != group || r.state.ServerName != "localhost" || r.state.ALPN != "http/1.1" {
						t.Errorf("server state %+v", r.state)
					}
				})
			}
		}
	}
}

func TestGoClientRefusesWhatItShould(t *testing.T) {
	ca, ids := testPKI(t)
	otherCA, _ := certs.NewCA("Someone else", time.Now())
	cases := []struct {
		name    string
		client  *tls.Config
		wantErr string
		server  func(error) bool // what the server's handshake saw
	}{
		{"a CA it does not trust", &tls.Config{RootCAs: otherCA.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS13}, "certificate signed by unknown authority", isPeerAlert},
		{"a name the certificate lacks", &tls.Config{RootCAs: ca.Pool(), ServerName: "wrong.example", MinVersion: tls.VersionTLS13}, "not wrong.example", isPeerAlert},
		{"only TLS 1.2", &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MaxVersion: tls.VersionTLS12}, "protocol version not supported", func(err error) bool {
			d, ok := alertOf(err)
			return ok && d == record.ProtocolVersion
		}},
		{"an application protocol the server lacks", &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}, "no application protocol", func(err error) bool {
			d, ok := alertOf(err)
			return ok && d == record.NoApplicationProtocol
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, results := echoServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: []string{"http/1.1"}})
			conn, err := tls.Dial("tcp", addr, tc.client)
			if err == nil {
				conn.Close()
				t.Fatal("the client accepted")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("client error %q, want it to mention %q", err, tc.wantErr)
			}
			if r := nextResult(t, results); r.err == nil || !tc.server(r.err) {
				t.Errorf("the server saw %v", r.err)
			}
		})
	}
}

func isPeerAlert(err error) bool {
	var ae *record.AlertError
	return errors.As(err, &ae) && ae.Level == record.LevelFatal
}

// Many clients at once against one server, with the race detector on.
func TestManyClientsAtOnce(t *testing.T) {
	ca, ids := testPKI(t)
	addr, results := echoServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256]})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS13})
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			msg := bytes.Repeat([]byte{byte(i)}, 30000+i*1000)
			go func() { conn.Write(msg); conn.CloseWrite() }()
			if back, err := io.ReadAll(conn); err != nil || !bytes.Equal(back, msg) {
				t.Errorf("client %d: %d of %d bytes, %v", i, len(back), len(msg), err)
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 24; i++ {
		if r := nextResult(t, results); r.err != nil {
			t.Errorf("%v", r.err)
		}
	}
}

// net/http runs on top of the connection unchanged.
func TestNetHTTPServesOverTheConnection(t *testing.T) {
	ca, ids := testPKI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello %s %s", r.Method, r.URL.Path)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte("0123456789abcdef"), 1<<16)) // 1 MiB
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(Listen(ln, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: []string{"http/1.1"}}))
	t.Cleanup(func() { srv.Close() })

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}}, Timeout: 20 * time.Second}
	base := "https://localhost:" + portOf(ln.Addr())

	resp, err := client.Get(base + "/hi")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello GET /hi" || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Errorf("%q %+v", body, resp.TLS)
	}

	resp, err = client.Get(base + "/big")
	if err != nil {
		t.Fatal(err)
	}
	big, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || len(big) != 1<<20 {
		t.Errorf("downloaded %d bytes: %v", len(big), err)
	}

	upload := bytes.Repeat([]byte("upload!"), 300000) // about 2 MiB
	resp, err = client.Post(base+"/echo", "application/octet-stream", bytes.NewReader(upload))
	if err != nil {
		t.Fatal(err)
	}
	back, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(back, upload) {
		t.Errorf("echoed %d of %d bytes: %v", len(back), len(upload), err)
	}
}

func portOf(a net.Addr) string {
	_, p, _ := net.SplitHostPort(a.String())
	return p
}

func haveTool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	return p
}

func writeCA(t *testing.T, ca *certs.CA) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, certs.EncodeCertificate(ca.DER), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// lineServer answers each line it reads with "echo: <line>", and closes when
// the client sends "bye".
func lineServer(t *testing.T, cfg *ServerConfig) (addr string, results chan echoResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	results = make(chan echoResult, 8)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				raw.SetDeadline(time.Now().Add(20 * time.Second))
				c := Server(raw, cfg)
				defer c.Close()
				if err := c.Handshake(); err != nil {
					results <- echoResult{err: err}
					return
				}
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					if sc.Text() == "bye" {
						break
					}
					fmt.Fprintf(c, "echo: %s\n", sc.Text())
				}
				results <- echoResult{state: c.ConnectionState(), err: sc.Err()}
			}()
		}
	}()
	return ln.Addr().String(), results
}

// OpenSSL's s_client, with its own key log: the secrets it derives must be
// the four this server logged, which only happens if both sides ran the key
// schedule over the same transcript.
func TestOpenSSLClient(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	caFile := writeCA(t, ca)
	cases := []struct {
		name  string
		kind  certs.KeyKind
		suite uint16
		group string
	}{
		{"ecdsa aes128 x25519", certs.ECDSAP256, TLSAES128GCMSHA256, "X25519"},
		{"ecdsa aes256 p256", certs.ECDSAP256, TLSAES256GCMSHA384, "P-256"},
		{"ed25519 chacha x25519", certs.Ed25519, TLSCHACHA20POLY1305SHA256, "X25519"},
		{"rsa aes128 p256", certs.RSA2048, TLSAES128GCMSHA256, "P-256"},
		{"ecdsa p384 aes256 x25519", certs.ECDSAP384, TLSAES256GCMSHA384, "X25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var serverLog bytes.Buffer
			addr, results := lineServer(t, &ServerConfig{
				Identity: ids[tc.kind], CipherSuites: []uint16{tc.suite}, ALPN: []string{"http/1.1"},
				KeyLog: keysched.NewKeyLog(&serverLog),
			})
			clientLog := filepath.Join(t.TempDir(), "client.keys")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", addr, "-servername", "localhost",
				"-CAfile", caFile, "-verify_return_error", "-verify_hostname", "localhost", "-tls1_3",
				"-groups", tc.group, "-alpn", "http/1.1", "-keylogfile", clientLog, "-quiet")
			cmd.Stdin = strings.NewReader("hello there\nsecond line\nbye\n")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("openssl: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "echo: hello there") || !strings.Contains(string(out), "echo: second line") {
				t.Errorf("openssl printed %q", out)
			}
			r := nextResult(t, results)
			if r.err != nil {
				t.Errorf("the server: %v", r.err)
			}
			if r.state.ALPN != "http/1.1" || r.state.CipherSuite != tc.suite {
				t.Errorf("state %+v", r.state)
			}

			theirs, err := os.ReadFile(clientLog)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
				if !strings.Contains(string(theirs), line) {
					t.Errorf("OpenSSL did not derive this secret: %s", line)
				}
			}
			if n := len(strings.Split(strings.TrimSpace(serverLog.String()), "\n")); n != 4 {
				t.Errorf("the server logged %d secrets, want 4", n)
			}
		})
	}
}

// curl, here built on SecureTransport and LibreSSL, over HTTP/1.1.
func TestCurl(t *testing.T) {
	curl := haveTool(t, "curl")
	ca, ids := testPKI(t)
	caFile := writeCA(t, ca)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello from the server\n") })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte("0123456789abcdef"), 1<<18)) // 4 MiB
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(Listen(ln, &ServerConfig{Identity: ids[certs.ECDSAP256], ALPN: []string{"http/1.1"}}))
	t.Cleanup(func() { srv.Close() })
	port := portOf(ln.Addr())

	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, curl, append([]string{"-sS", "--cacert", caFile, "--http1.1"}, args...)...).CombinedOutput()
		return string(out), err
	}
	out, err := run("https://localhost:" + port + "/")
	if err != nil {
		t.Skipf("this curl cannot complete a TLS 1.3 handshake with a private CA: %v: %s", err, out)
	}
	if out != "hello from the server\n" {
		t.Errorf("curl printed %q", out)
	}
	out, err = run("-o", "/dev/null", "-w", "%{size_download}", "https://localhost:"+port+"/big")
	if err != nil || out != "4194304" {
		t.Errorf("downloaded %q: %v", out, err)
	}
	// The same server refused by curl when it does not trust the CA.
	if out, err := exec.Command(curl, "-sS", "--http1.1", "https://localhost:"+port+"/").CombinedOutput(); err == nil {
		t.Errorf("curl trusted a private CA without being told to: %s", out)
	}
}
