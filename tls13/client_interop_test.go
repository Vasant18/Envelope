package tls13

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
)

func goCertificate(id *certs.Identity) tls.Certificate {
	return tls.Certificate{Certificate: id.Chain, PrivateKey: id.Key}
}

func rootPool(roots ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, r := range roots {
		p.AddCert(r)
	}
	return p
}

// goEchoServer is a Go TLS 1.3 server that echoes what it reads and reports
// each connection's state.
func goEchoServer(t *testing.T, cfg *tls.Config) (addr string, states chan tls.ConnectionState, errs chan error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	states, errs = make(chan tls.ConnectionState, 16), make(chan error, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					errs <- err
					return
				}
				states <- tc.ConnectionState()
				io.Copy(tc, tc)
			}()
		}
	}()
	return ln.Addr().String(), states, errs
}

func dialOurs(t *testing.T, addr string, cfg *ClientConfig) *Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetDeadline(time.Now().Add(20 * time.Second))
	t.Cleanup(func() { raw.Close() })
	return ClientConn(raw, cfg)
}

func echoRoundTrip(t *testing.T, c *Conn, size int) {
	t.Helper()
	msg := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
	go func() { c.Write(msg); c.CloseWrite() }()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echoed %d of %d bytes: %v", len(got), len(msg), err)
	}
}

// Our client against Go's TLS 1.3 server: every key kind, suite and group.
func TestOurClientAgainstGoServer(t *testing.T) {
	ca, ids := testPKI(t)
	curves := map[uint16]tls.CurveID{handshake.GroupX25519: tls.X25519, handshake.GroupSecp256r1: tls.CurveP256}
	for kind, id := range ids {
		for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
			for group, curve := range curves {
				t.Run(fmt.Sprintf("%s/%s/%s", kind, suiteName(suite), handshake.GroupName(group)), func(t *testing.T) {
					addr, states, errs := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(id)}, MinVersion: tls.VersionTLS13,
						NextProtos: []string{"h2", "http/1.1"}, CurvePreferences: []tls.CurveID{curve}})
					c := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert},
						CipherSuites: []uint16{suite}, Groups: []uint16{group}, ALPN: []string{"http/1.1"}})
					if err := c.Handshake(); err != nil {
						select {
						case e := <-errs:
							t.Fatalf("client: %v; the Go server: %v", err, e)
						default:
							t.Fatal(err)
						}
					}
					st := c.ConnectionState()
					if st.CipherSuite != suite || st.Group != group || st.ALPN != "http/1.1" || len(st.VerifiedChain) != 2 {
						t.Errorf("state %+v", st)
					}
					echoRoundTrip(t, c, 70000)
					select {
					case gs := <-states:
						if gs.CipherSuite != suite || gs.NegotiatedProtocol != "http/1.1" || gs.ServerName != "localhost" || gs.Version != tls.VersionTLS13 {
							t.Errorf("the Go server's view: %+v", gs)
						}
					case <-time.After(5 * time.Second):
						t.Error("the Go server never reported")
					}
				})
			}
		}
	}
}

func TestOurClientAgainstGoServerThatAsksForACertificate(t *testing.T) {
	ca, ids := testPKI(t)
	cca, _ := clientPKI(t)
	for _, kind := range []certs.KeyKind{certs.ECDSAP256, certs.Ed25519, certs.RSA2048} {
		t.Run(string(kind), func(t *testing.T) {
			addr, states, _ := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: rootPool(cca.Cert)})
			id := clientCert(t, cca, kind, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
			c := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Identity: id})
			if err := c.Handshake(); err != nil {
				t.Fatal(err)
			}
			echoRoundTrip(t, c, 5000)
			gs := <-states
			if len(gs.PeerCertificates) != 1 || gs.PeerCertificates[0].Subject.CommonName != "client.test" {
				t.Errorf("the Go server saw %v", gs.PeerCertificates)
			}
		})
	}
	t.Run("with nothing to send, to a server that requires one", func(t *testing.T) {
		addr, _, errs := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: rootPool(cca.Cert)})
		c := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		if err := c.Handshake(); err != nil {
			t.Fatal(err) // the client's side is done; the server refuses afterwards
		}
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("a client with no certificate was served")
		}
		if err := <-errs; err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("the Go server: %v", err)
		}
	})
}

// Go's client, with a certificate, against our server in mutual TLS mode.
func TestGoClientWithACertificateAgainstOurServer(t *testing.T) {
	ca, ids := testPKI(t)
	cca, _ := clientPKI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		st  ConnectionState
		err error
	}
	results := make(chan result, 8)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				raw.SetDeadline(time.Now().Add(20 * time.Second))
				c := Server(raw, &ServerConfig{Identity: ids[certs.ECDSAP256], ClientAuth: RequireClientCert, ClientRoots: []*x509.Certificate{cca.Cert}})
				defer c.Close()
				if err := c.Handshake(); err != nil {
					results <- result{err: err}
					return
				}
				_, err := io.Copy(c, c)
				results <- result{st: c.ConnectionState(), err: err}
			}()
		}
	}()
	for _, kind := range []certs.KeyKind{certs.ECDSAP256, certs.ECDSAP384, certs.Ed25519, certs.RSA2048} {
		id := clientCert(t, cca, kind, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{goCertificate(id)}})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		msg := bytes.Repeat([]byte("mutual "), 3000)
		go func() { conn.Write(msg); conn.CloseWrite() }()
		if back, err := io.ReadAll(conn); err != nil || !bytes.Equal(back, msg) {
			t.Errorf("%s: echoed %d of %d bytes: %v", kind, len(back), len(msg), err)
		}
		conn.Close()
		r := <-results
		if r.err != nil || len(r.st.PeerCertificates) != 1 || len(r.st.VerifiedChain) != 2 {
			t.Errorf("%s: server saw %v, %v", kind, r.st.PeerCertificates, r.err)
		}
	}
	// A Go client with no certificate is refused when one is required.
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13})
	if err == nil {
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "certificate required") {
		t.Errorf("a Go client with no certificate: %v", err)
	}
	if r := <-results; r.err == nil {
		t.Error("the server accepted a client with no certificate")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

// OpenSSL's s_server: our client must complete the handshake, read a page
// (OpenSSL sends tickets first, which the client drops), and derive the same
// secrets OpenSSL logs.
func TestOurClientAgainstOpenSSLServer(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	cca, _ := clientPKI(t)
	dir := t.TempDir()
	cases := []struct {
		name   string
		kind   certs.KeyKind
		suite  uint16
		sname  string
		group  string
		gid    uint16
		mutual bool
	}{
		{"ecdsa aes128 x25519", certs.ECDSAP256, TLSAES128GCMSHA256, "TLS_AES_128_GCM_SHA256", "X25519", handshake.GroupX25519, false},
		{"ecdsa aes256 p256", certs.ECDSAP256, TLSAES256GCMSHA384, "TLS_AES_256_GCM_SHA384", "P-256", handshake.GroupSecp256r1, false},
		{"ed25519 chacha x25519", certs.Ed25519, TLSCHACHA20POLY1305SHA256, "TLS_CHACHA20_POLY1305_SHA256", "X25519", handshake.GroupX25519, false},
		{"rsa aes128 p256", certs.RSA2048, TLSAES128GCMSHA256, "TLS_AES_128_GCM_SHA256", "P-256", handshake.GroupSecp256r1, false},
		{"ecdsa p384 aes256 x25519", certs.ECDSAP384, TLSAES256GCMSHA384, "TLS_AES_256_GCM_SHA384", "X25519", handshake.GroupX25519, false},
		{"mutual, ecdsa", certs.ECDSAP256, TLSAES128GCMSHA256, "TLS_AES_128_GCM_SHA256", "X25519", handshake.GroupX25519, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := filepath.Join(dir, fmt.Sprint(i))
			if err := certs.WriteFiles(d, ca, ids[tc.kind]); err != nil {
				t.Fatal(err)
			}
			clientCA := filepath.Join(d, "client-ca.pem")
			os.WriteFile(clientCA, certs.EncodeCertificate(cca.DER), 0o644)
			theirLog := filepath.Join(d, "server.keys")
			port := freePort(t)
			args := []string{"s_server", "-accept", "127.0.0.1:" + port, "-cert", filepath.Join(d, "server.pem"), "-key", filepath.Join(d, "server.key"),
				"-tls1_3", "-www", "-quiet", "-ciphersuites", tc.sname, "-groups", tc.group, "-keylogfile", theirLog}
			if tc.mutual {
				args = append(args, "-Verify", "1", "-verify_return_error", "-CAfile", clientCA)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, openssl, args...)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); cmd.Wait() }()
			for i := 0; ; i++ {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 200*time.Millisecond)
				if err == nil {
					c.Close()
					break
				}
				if i > 50 {
					t.Fatalf("s_server did not start: %s", out.String())
				}
				time.Sleep(100 * time.Millisecond)
			}

			var ours bytes.Buffer
			cfg := &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, CipherSuites: []uint16{tc.suite}, Groups: []uint16{tc.gid}, KeyLog: keysched.NewKeyLog(&ours)}
			if tc.mutual {
				cfg.Identity = clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
			}
			c := dialOurs(t, "127.0.0.1:"+port, cfg)
			if _, err := c.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			page, err := io.ReadAll(c)
			if err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if !strings.HasPrefix(string(page), "HTTP/1.0 200") || !strings.Contains(string(page), "Cipher is "+tc.sname) {
				t.Errorf("the page: %.300s", page)
			}
			if tc.mutual && !strings.Contains(string(page), "Client certificate") && !strings.Contains(string(page), "client.test") {
				t.Logf("(the page does not show the client certificate)")
			}
			st := c.ConnectionState()
			if st.CipherSuite != tc.suite || st.Group != tc.gid {
				t.Errorf("state %+v", st)
			}
			c.Close()
			time.Sleep(200 * time.Millisecond)
			theirs, _ := os.ReadFile(theirLog)
			lines := strings.Split(strings.TrimSpace(ours.String()), "\n")
			if len(lines) != 4 {
				t.Fatalf("our key log has %d lines", len(lines))
			}
			for _, line := range lines {
				if !strings.Contains(string(theirs), line) {
					t.Errorf("OpenSSL did not log this secret: %s", line)
				}
			}
		})
	}
	// A refusal from OpenSSL's side: it does not trust our client's CA.
	t.Run("a server that rejects the client certificate", func(t *testing.T) {
		d := filepath.Join(dir, "reject")
		certs.WriteFiles(d, ca, ids[certs.ECDSAP256])
		other, _ := certs.NewCA("Not the client CA", time.Now())
		unrelated := filepath.Join(d, "other.pem")
		os.WriteFile(unrelated, certs.EncodeCertificate(other.DER), 0o644)
		port := freePort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, openssl, "s_server", "-accept", "127.0.0.1:"+port, "-cert", filepath.Join(d, "server.pem"), "-key", filepath.Join(d, "server.key"),
			"-tls1_3", "-www", "-quiet", "-Verify", "1", "-verify_return_error", "-CAfile", unrelated)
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
		c := dialOurs(t, "127.0.0.1:"+port, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert},
			Identity: clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)})
		c.Handshake()
		_, err := c.Read(make([]byte, 1))
		if err == nil {
			t.Error("OpenSSL served a client whose certificate it does not trust")
		} else if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "alert") {
			t.Logf("refused with %v", err)
		}
	})
}
