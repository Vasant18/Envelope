package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
	"github.com/Vasant18/Envelope/tls13"
)

func capture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "decrypt", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Three real OpenSSL 4.1 conversations, one per cipher suite, decrypted with
// the key log OpenSSL wrote. Both Finished messages must check out against the
// transcript, which ties the schedule, the hash and the record cipher to a
// real implementation.
func TestDecryptRealOpenSSLCaptures(t *testing.T) {
	for _, c := range []struct{ name, suite string }{
		{"aes128-gcm", "TLS_AES_128_GCM_SHA256"},
		{"aes256-gcm", "TLS_AES_256_GCM_SHA384"},
		{"chacha20-poly1305", "TLS_CHACHA20_POLY1305_SHA256"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			err := decryptConversation(&out,
				capture(t, "openssl41-"+c.name+"-client.bin"),
				capture(t, "openssl41-"+c.name+"-server.bin"),
				capture(t, "openssl41-"+c.name+".keys"))
			if err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			s := out.String()
			for _, want := range []string{
				"cipher suite  " + c.suite,
				`ClientHello (`, `server name "localhost"`,
				"EncryptedExtensions (", "Certificate (", "1 certificate(s): 353 bytes",
				"CertificateVerify (", "ecdsa_secp256r1_sha256",
				"NewSessionTicket (", "valid for 7200 seconds",
				`application_data, 27 bytes: "GET /hello.txt HTTP/1.0\r\n\r\n"`,
				"alert: warning close_notify",
			} {
				if !strings.Contains(s, want) {
					t.Errorf("output lacks %q", want)
				}
			}
			// The page the server sent is the file in testdata, found in the plaintext.
			hello := string(capture(t, "hello.txt"))
			if !strings.Contains(s, strings.ReplaceAll(strings.TrimSuffix(hello, "\n"), `"`, `\"`)) {
				t.Errorf("the decrypted page is not in the output:\n%s", s)
			}
			if got := strings.Count(s, "✓ verify_data matches the transcript"); got != 2 || strings.Contains(s, "✗") {
				t.Errorf("%d Finished messages verified:\n%s", got, s)
			}
			// Every protected record decrypted: no line says otherwise.
			if strings.Contains(s, "cannot be decrypted") || strings.Contains(s, "stopped:") {
				t.Errorf("a record was not decrypted:\n%s", s)
			}
		})
	}
}

func TestDecryptWithTheWrongKeys(t *testing.T) {
	client, server := capture(t, "openssl41-aes128-gcm-client.bin"), capture(t, "openssl41-aes128-gcm-server.bin")
	keys := capture(t, "openssl41-aes128-gcm.keys")

	t.Run("another connection's secrets", func(t *testing.T) {
		var out bytes.Buffer
		// The AES-256 key log has other client random: nothing matches.
		err := decryptConversation(&out, client, server, capture(t, "openssl41-aes256-gcm.keys"))
		if err == nil || !strings.Contains(err.Error(), "key log has no") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("a secret changed by one digit", func(t *testing.T) {
		bad := bytes.Replace(keys, []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET "), []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET "), 1)
		lines := strings.Split(string(bad), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "SERVER_HANDSHAKE_TRAFFIC_SECRET ") {
				f := strings.Fields(l)
				f[2] = flipHexDigit(f[2])
				lines[i] = strings.Join(f, " ")
			}
		}
		var out bytes.Buffer
		err := decryptConversation(&out, client, server, []byte(strings.Join(lines, "\n")))
		if err == nil || !strings.Contains(out.String(), "cannot be decrypted") || !strings.Contains(out.String(), "bad_record_mac") {
			t.Fatalf("%v\n%s", err, out.String())
		}
	})
	t.Run("a key log with a malformed line", func(t *testing.T) {
		if err := decryptConversation(io.Discard, client, server, []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET onlytwo\n")); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("a changed record", func(t *testing.T) {
		bad := bytes.Clone(server)
		// Near the end: inside the last protected record, the close_notify.
		bad[len(bad)-3] ^= 1
		var out bytes.Buffer
		err := decryptConversation(&out, client, bad, keys)
		if err == nil || !strings.Contains(out.String(), "cannot be decrypted") {
			t.Fatalf("%v\n%s", err, out.String())
		}
		// The records before it were fine, and still print.
		if !strings.Contains(out.String(), "Hello from the Envelope test server") {
			t.Error("records before the damage were not shown")
		}
	})
	t.Run("a truncated capture", func(t *testing.T) {
		var out bytes.Buffer
		err := decryptConversation(&out, client, server[:len(server)-10], keys)
		if err == nil {
			t.Error("a record cut short was accepted")
		}
	})
	t.Run("streams the wrong way round", func(t *testing.T) {
		if err := decryptConversation(io.Discard, server, client, keys); err == nil {
			t.Error("accepted")
		}
	})
}

func flipHexDigit(s string) string {
	b := []byte(s)
	if b[0] == '0' {
		b[0] = '1'
	} else {
		b[0] = '0'
	}
	return string(b)
}

// A Finished that does not match is flagged, not silently accepted. The
// records still decrypt (their keys come from the key log), so the transcript
// is what is altered: one byte of the client's legacy session id, which is in
// the transcript but not in any key the log provides.
func TestDecryptFlagsAFinishedThatDoesNotMatchTheTranscript(t *testing.T) {
	client := bytes.Clone(capture(t, "openssl41-aes128-gcm-client.bin"))
	client[5+4+2+32+1] ^= 1
	var out bytes.Buffer
	_ = decryptConversation(&out, client, capture(t, "openssl41-aes128-gcm-server.bin"), capture(t, "openssl41-aes128-gcm.keys"))
	if !strings.Contains(out.String(), "✗ verify_data does not match the transcript") {
		t.Errorf("a changed transcript was not flagged:\n%s", out.String())
	}
}

// recordingConn copies what is read and written, per direction.
type recordingConn struct {
	net.Conn
	mu    *sync.Mutex
	read  *bytes.Buffer
	wrote *bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.read.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.wrote.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// A live conversation between Go's own TLS client and server, captured as it
// went by and decrypted with the key log Go wrote.
func TestDecryptAConversationBetweenGoClientAndServer(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	var keylog bytes.Buffer
	var mu sync.Mutex
	srvCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS13, KeyLogWriter: &lockedWriter{&mu, &keylog}}
	cliCfg := &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13}

	srvConn, cliConn := net.Pipe()
	var c2s, s2c bytes.Buffer
	// The client's conn sees the client's writes (client to server) and reads.
	cliRec := &recordingConn{Conn: cliConn, mu: &mu, read: &s2c, wrote: &c2s}
	deadline := time.Now().Add(10 * time.Second)
	srvConn.SetDeadline(deadline)
	cliConn.SetDeadline(deadline)

	done := make(chan error, 1)
	go func() {
		s := tls.Server(srvConn, srvCfg)
		buf := make([]byte, 64)
		n, err := s.Read(buf)
		if err != nil {
			done <- err
			return
		}
		_, err = s.Write(append([]byte("echo: "), buf[:n]...))
		s.Close()
		done <- err
	}()
	cl := tls.Client(cliRec, cliCfg)
	if _, err := cl.Write([]byte("secret=hunter2")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, err := cl.Read(reply)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if string(reply[:n]) != "echo: secret=hunter2" {
		t.Fatalf("reply %q", reply[:n])
	}
	cl.Close()
	if err := <-done; err != nil {
		t.Fatalf("server: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	var out bytes.Buffer
	if err := decryptConversation(&out, c2s.Bytes(), s2c.Bytes(), keylog.Bytes()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	s := out.String()
	for _, want := range []string{`"secret=hunter2"`, `"echo: secret=hunter2"`, "Certificate (", "ecdsa_secp256r1_sha256", "✓ verify_data matches the transcript"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "✗") {
		t.Errorf("a Finished did not verify:\n%s", s)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// A KeyUpdate in the middle of the application data: the sender moves to the
// next traffic secret, and the records after it only open with that one.
func TestDecryptFollowsAKeyUpdate(t *testing.T) {
	suite := keysched.AES128GCMSHA256
	var clientRandom [32]byte
	rand.Read(clientRandom[:])
	hs, ap := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)

	// A client stream: ClientHello (plaintext), Finished under the handshake
	// key, data, a KeyUpdate, data under the next key.
	cl := newTestClientHello(t, clientRandom)
	var stream bytes.Buffer
	wr := record.NewWriter(&stream)
	wr.Version = record.VersionTLS10
	if err := record.NewMessageWriter(wr).Write(cl); err != nil {
		t.Fatal(err)
	}
	wr.Version = record.VersionTLS12
	hsProt, _ := tls13.ProtectorFor(suite, hs)
	wr.Protect(hsProt)
	finKey, _ := keysched.FinishedKey(suite, hs)
	tx := keysched.NewTranscript(suite)
	tx.Add(cl.Raw)
	fin := record.Message{Type: record.Finished, Body: keysched.FinishedVerifyData(suite, finKey, tx.Sum())}
	if err := record.NewMessageWriter(wr).Write(fin); err != nil {
		t.Fatal(err)
	}
	apProt, _ := tls13.ProtectorFor(suite, ap)
	wr.Protect(apProt)
	wr.Write(record.ApplicationData, []byte("before the update"))
	if err := record.NewMessageWriter(wr).Write(record.Message{Type: record.KeyUpdate, Body: []byte{0}}); err != nil {
		t.Fatal(err)
	}
	next, _ := keysched.NextTrafficSecret(suite, ap)
	nextProt, _ := tls13.ProtectorFor(suite, next)
	wr.Protect(nextProt)
	wr.Write(record.ApplicationData, []byte("after the update"))

	d := decryptStream(stream.Bytes(), suite, hs, ap)
	if d.err != nil {
		t.Fatal(d.err)
	}
	var text strings.Builder
	for _, l := range d.lines {
		text.WriteString(l.text + "\n")
	}
	for _, want := range []string{`"before the update"`, "KeyUpdate (1 bytes)", `"after the update"`} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, text.String())
		}
	}

	if strings.Contains(text.String(), "cannot be decrypted") {
		t.Error("the record after the update did not open")
	}
}

func newTestClientHello(t *testing.T, random [32]byte) record.Message {
	t.Helper()
	c, err := tls13.NewClient(tls13.ClientConfig{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.Hello.Random = random
	msg, err := c.Hello.Message()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}
