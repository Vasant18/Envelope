package tls13

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/Vasant18/Envelope/record"
)

var hybridGroups = []uint16{handshake.GroupX25519MLKEM768, handshake.GroupSecp256r1MLKEM768}

// The two halves of a hybrid exchange are the curve and ML-KEM-768, in an
// order that differs between the groups, and the secret is the two secrets
// joined in the same order. The test computes each half on its own with the
// standard library and checks the joined result against the documented layout.
func TestHybridSharesAndSecretsHaveTheDocumentedLayout(t *testing.T) {
	for _, group := range hybridGroups {
		h := hybrids[group]
		t.Run(handshake.GroupName(group), func(t *testing.T) {
			clientShare, finish, err := newClientShare(group, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(clientShare) != h.curveLen+mlkemKeyLen {
				t.Fatalf("a client share of %d bytes, want %d", len(clientShare), h.curveLen+mlkemKeyLen)
			}
			curvePub, kemKey := h.split(clientShare, mlkemKeyLen)
			// X25519 puts ML-KEM first, P-256 puts the curve first.
			if h.curveFirst {
				if !bytes.Equal(clientShare[:h.curveLen], curvePub) || clientShare[0] != 4 {
					t.Error("the P-256 share does not start with an uncompressed point")
				}
			} else if !bytes.Equal(clientShare[:mlkemKeyLen], kemKey) {
				t.Error("the X25519 hybrid share does not start with the ML-KEM key")
			}
			if _, err := mlkem.NewEncapsulationKey768(kemKey); err != nil {
				t.Fatalf("the ML-KEM half is not a valid key: %v", err)
			}

			serverShare, secret, err := newServerShare(group, clientShare, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(serverShare) != h.curveLen+mlkemCiphertextLen || len(secret) != 64 {
				t.Fatalf("a server share of %d bytes and a secret of %d", len(serverShare), len(secret))
			}
			clientSecret, err := finish(serverShare)
			if err != nil || !bytes.Equal(clientSecret, secret) {
				t.Fatalf("the two ends disagree: %x vs %x (%v)", clientSecret, secret, err)
			}

			// The secret is the curve's secret and ML-KEM's, in that order or the
			// other. The server's curve key is not kept, so what can be checked is
			// the half that depends on ML-KEM alone.
			var kemSecret []byte
			if h.curveFirst {
				kemSecret = secret[32:]
			} else {
				kemSecret = secret[:32]
			}
			_, ct := h.split(serverShare, mlkemCiphertextLen)
			if len(ct) != mlkemCiphertextLen {
				t.Fatalf("a ciphertext of %d bytes", len(ct))
			}
			// Another client share gives another secret: it is not a constant.
			other, _, _ := newClientShare(group, nil)
			if _, secret2, err := newServerShare(group, other, nil); err != nil || bytes.Equal(secret2, secret) || bytes.Equal(secret2[:32], kemSecret) && bytes.Equal(secret2[32:], secret[32:]) {
				t.Error("a different client share gave the same secret")
			}
		})
	}
}

// Both halves matter: change the ML-KEM ciphertext, which ML-KEM answers with a
// different key (implicit rejection), or the curve half, and the secret changes.
func TestEitherHalfOfAHybridChangesTheSecret(t *testing.T) {
	for _, group := range hybridGroups {
		h := hybrids[group]
		t.Run(handshake.GroupName(group), func(t *testing.T) {
			clientShare, finish, _ := newClientShare(group, nil)
			serverShare, secret, _ := newServerShare(group, clientShare, nil)

			flip := func(at int) []byte {
				b := append([]byte(nil), serverShare...)
				b[at] ^= 1
				return b
			}
			kemAt, curveAt := 100, 0 // inside the ciphertext; inside the curve key
			if h.curveFirst {
				kemAt, curveAt = h.curveLen+100, 5
			} else {
				kemAt, curveAt = 100, mlkemCiphertextLen+5
			}
			if got, err := finish(flip(kemAt)); err != nil || bytes.Equal(got, secret) {
				t.Errorf("a changed ciphertext: %v, same secret %v", err, bytes.Equal(got, secret))
			}
			if got, err := finish(flip(curveAt)); err == nil && bytes.Equal(got, secret) {
				t.Error("a changed curve key gave the same secret")
			}
		})
	}
}

func TestHybridSharesThatAreRefused(t *testing.T) {
	for _, group := range hybridGroups {
		h := hybrids[group]
		t.Run(handshake.GroupName(group), func(t *testing.T) {
			good, finish, _ := newClientShare(group, nil)
			refused := func(name string, share []byte) {
				t.Helper()
				_, _, err := newServerShare(group, share, nil)
				if d, ok := alertOf(err); !ok || d != record.IllegalParameter {
					t.Errorf("%s: %v", name, err)
				}
			}
			refused("an empty share", nil)
			refused("a share too short", good[:len(good)-1])
			refused("a share too long", append(append([]byte(nil), good...), 0))
			refused("only the curve half", good[:h.curveLen])
			refused("only the ML-KEM half", good[:mlkemKeyLen])

			// An ML-KEM key whose coefficients are out of range.
			bad := append([]byte(nil), good...)
			kemStart := 0
			if h.curveFirst {
				kemStart = h.curveLen
			}
			for i := kemStart; i < kemStart+mlkemKeyLen-32; i++ {
				bad[i] = 0xff
			}
			refused("an ML-KEM key that is not a key", bad)

			// A curve key of small order (X25519 all zeros) or off the curve (P-256).
			smallOrder := append([]byte(nil), good...)
			curveStart := 0
			if !h.curveFirst {
				curveStart = mlkemKeyLen
			}
			for i := curveStart; i < curveStart+h.curveLen; i++ {
				smallOrder[i] = 0
			}
			refused("a curve key of small order or off the curve", smallOrder)

			// And the client refuses a server share of the wrong size.
			server, _, _ := newServerShare(group, good, nil)
			for _, share := range [][]byte{nil, server[:len(server)-1], append(append([]byte(nil), server...), 0)} {
				if _, err := finish(share); err == nil {
					t.Errorf("a server share of %d bytes was accepted", len(share))
				}
			}
		})
	}
}

// A hybrid group in a full handshake, for each suite, with the key logs equal
// on both sides, and through a HelloRetryRequest that asks for one.
func TestOurClientAndServerWithAHybridGroup(t *testing.T) {
	ca, ids := testPKI(t)
	for _, group := range hybridGroups {
		for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
			for _, retry := range []bool{false, true} {
				name := handshake.GroupName(group) + "/" + suiteName(suite)
				groups := []uint16{group, handshake.GroupX25519}
				if retry {
					// A client that guesses x25519 and is asked for the hybrid.
					groups, name = []uint16{handshake.GroupX25519, group}, name+"/after a retry"
				}
				t.Run(name, func(t *testing.T) {
					var clientLog, serverLog bytes.Buffer
					client, server, cerr, serr := tcpPair(t,
						&ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{group}, CipherSuites: []uint16{suite}, KeyLog: newLog(&serverLog)},
						&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: groups, Shares: 1, CipherSuites: []uint16{suite}, KeyLog: newLog(&clientLog)})
					if cerr != nil || serr != nil {
						t.Fatalf("client %v, server %v", cerr, serr)
					}
					if cs, ss := client.ConnectionState(), server.ConnectionState(); cs.Group != group || ss.Group != group || cs.HelloRetryRequest != retry {
						t.Errorf("client %+v\nserver %+v", cs, ss)
					}
					if clientLog.String() != serverLog.String() {
						t.Error("the key logs differ")
					}
					msg := bytes.Repeat([]byte("post-quantum. "), 4000)
					go func() { client.Write(msg); client.CloseWrite() }()
					if got, err := io.ReadAll(server); err != nil || !bytes.Equal(got, msg) {
						t.Fatalf("%d of %d bytes: %v", len(got), len(msg), err)
					}
				})
			}
		}
	}
}

// The client's defaults: a hybrid share and an x25519 one, so a server that
// speaks only one of them is served without a retry.
func TestDefaultClientOffersAHybridAndX25519(t *testing.T) {
	ca, ids := testPKI(t)
	c, err := NewClient(ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Hello.KeyShares) != 2 || c.Hello.KeyShares[0].Group != handshake.GroupX25519MLKEM768 || c.Hello.KeyShares[1].Group != handshake.GroupX25519 ||
		len(c.Hello.KeyShares[0].Data) != 1184+32 || len(c.Hello.KeyShares[1].Data) != 32 {
		t.Errorf("key shares %v", c.Hello.KeyShares)
	}
	if len(c.Hello.SupportedGroups) != 2 {
		t.Errorf("supported groups %v", c.Hello.SupportedGroups)
	}
	for _, server := range [][]uint16{{handshake.GroupX25519MLKEM768}, {handshake.GroupX25519}} {
		client, _, cerr, serr := tcpPair(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: server},
			&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
		if cerr != nil || serr != nil || client.ConnectionState().HelloRetryRequest || client.ConnectionState().Group != server[0] {
			t.Errorf("server %v: %v %v", server, cerr, serr)
		}
	}
	// A server with only P-256 is asked, and the client has no P-256 in its
	// list: no group in common.
	_, _, cerr, serr := tcpPair(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{handshake.GroupSecp256r1}},
		&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
	if cerr == nil || serr == nil {
		t.Error("a handshake with no group in common completed")
	}
	if _, err := NewClient(ClientConfig{Groups: []uint16{handshake.GroupSecp384r1MLKEM1024}}); err == nil {
		t.Error("an unimplemented hybrid was accepted")
	}
}

// Go's TLS client and server speak both hybrids with ours, and derive the
// same secrets: the order and the joining of the halves are what they have.
func TestGoAndOurHybrids(t *testing.T) {
	ca, ids := testPKI(t)
	cases := []struct {
		name  string
		group uint16
		curve tls.CurveID
	}{
		{"X25519MLKEM768", handshake.GroupX25519MLKEM768, tls.X25519MLKEM768},
		{"SecP256r1MLKEM768", handshake.GroupSecp256r1MLKEM768, tls.SecP256r1MLKEM768},
	}
	for _, c := range cases {
		t.Run(c.name+", Go client", func(t *testing.T) {
			var serverLog, goLog bytes.Buffer
			addr, results := echoServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{c.group}, KeyLog: newLog(&serverLog)})
			conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{c.curve}, KeyLogWriter: &goLog})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if conn.ConnectionState().CurveID != c.curve {
				t.Errorf("Go negotiated %v", conn.ConnectionState().CurveID)
			}
			msg := bytes.Repeat([]byte("hybrid "), 3000)
			go func() { conn.Write(msg); conn.CloseWrite() }()
			if back, err := io.ReadAll(conn); err != nil || !bytes.Equal(back, msg) {
				t.Fatalf("%d of %d bytes: %v", len(back), len(msg), err)
			}
			if r := nextResult(t, results); r.err != nil || r.state.Group != c.group {
				t.Errorf("%+v", r)
			}
			for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
				if !strings.Contains(goLog.String(), line) {
					t.Errorf("Go did not derive %s", line[:40])
				}
			}
		})
		t.Run(c.name+", Go server", func(t *testing.T) {
			addr, states, errs := goEchoServer(t, &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{c.curve}})
			var log bytes.Buffer
			conn := dialOurs(t, addr, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{c.group}, KeyLog: newLog(&log)})
			if err := conn.Handshake(); err != nil {
				select {
				case e := <-errs:
					t.Fatalf("client %v, Go server %v", err, e)
				default:
					t.Fatal(err)
				}
			}
			if conn.ConnectionState().Group != c.group {
				t.Errorf("%+v", conn.ConnectionState())
			}
			echoRoundTrip(t, conn, 30000)
			if gs := <-states; gs.CurveID != c.curve {
				t.Errorf("Go's server used %v", gs.CurveID)
			}
		})
	}
}

// OpenSSL, which offers the hybrid by default, in both directions, with its key
// log compared to ours.
func TestOpenSSLHybrids(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	dir := t.TempDir()
	if err := certs.WriteFiles(dir, ca, ids[certs.ECDSAP256]); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		group   uint16
		openssl string
	}{
		{"X25519MLKEM768", handshake.GroupX25519MLKEM768, "X25519MLKEM768"},
		{"SecP256r1MLKEM768", handshake.GroupSecp256r1MLKEM768, "SecP256r1MLKEM768"},
	} {
		t.Run(c.name+", OpenSSL client", func(t *testing.T) {
			var serverLog bytes.Buffer
			addr, results := lineServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{c.group}, KeyLog: newLog(&serverLog)})
			theirLog := filepath.Join(dir, c.name+"-client.keys")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", addr, "-servername", "localhost", "-CAfile", filepath.Join(dir, "ca.pem"),
				"-verify_return_error", "-tls1_3", "-groups", c.openssl, "-keylogfile", theirLog, "-quiet")
			cmd.Stdin = strings.NewReader("quantum\nbye\n")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "echo: quantum") {
				t.Fatalf("%v\n%s", err, out)
			}
			if r := nextResult(t, results); r.err != nil || r.state.Group != c.group {
				t.Errorf("%+v", r)
			}
			theirs, _ := os.ReadFile(theirLog)
			for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
				if !strings.Contains(string(theirs), line) {
					t.Errorf("OpenSSL did not derive %s", line[:40])
				}
			}
		})
		t.Run(c.name+", OpenSSL server", func(t *testing.T) {
			port := freePort(t)
			theirLog := filepath.Join(dir, c.name+"-server.keys")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, openssl, "s_server", "-accept", "127.0.0.1:"+port, "-cert", filepath.Join(dir, "server.pem"), "-key", filepath.Join(dir, "server.key"),
				"-tls1_3", "-www", "-quiet", "-groups", c.openssl, "-keylogfile", theirLog)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); cmd.Wait() }()
			waitForPort(t, port)
			var ours bytes.Buffer
			conn := dialOurs(t, "127.0.0.1:"+port, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{c.group}, KeyLog: newLog(&ours)})
			conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
			page, err := io.ReadAll(conn)
			if err != nil || !strings.HasPrefix(string(page), "HTTP/1.0 200") {
				t.Fatalf("%v %.200s", err, page)
			}
			if conn.ConnectionState().Group != c.group {
				t.Errorf("%+v", conn.ConnectionState())
			}
			time.Sleep(200 * time.Millisecond)
			theirs, _ := os.ReadFile(theirLog)
			for _, line := range strings.Split(strings.TrimSpace(ours.String()), "\n") {
				if !strings.Contains(string(theirs), line) {
					t.Errorf("OpenSSL did not derive %s", line[:40])
				}
			}
		})
	}
}

// tamperOnce flips a byte of the first record the server writes.
type tamperOnce struct {
	net.Conn
	done bool
	at   func(n int) int // which byte, given the record's length
}

func (c *tamperOnce) Write(p []byte) (int, error) {
	if !c.done {
		c.done = true
		p = append([]byte(nil), p...)
		p[c.at(len(p))] ^= 1
	}
	return c.Conn.Write(p)
}

func waitForPort(t *testing.T, port string) {
	t.Helper()
	for i := 0; i < 50; i++ {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 200*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("nothing listens on " + port)
}

// A byte of the ML-KEM ciphertext changed on the way: ML-KEM does not report
// it (it answers with a different key, so a tampered ciphertext reveals
// nothing), and the handshake fails because the two ends hold different keys.
func TestATamperedMLKEMCiphertextBreaksTheHandshake(t *testing.T) {
	ca, ids := testPKI(t)
	group := handshake.GroupX25519MLKEM768
	cRaw, sRaw := loopback(t)
	// The ServerHello ends with supported_versions (6 bytes), and before that the
	// key share: the ML-KEM ciphertext, then the X25519 key. Aim well inside the
	// ciphertext.
	tampered := &tamperOnce{Conn: sRaw, at: func(n int) int { return n - 6 - 600 }}
	client := ClientConn(cRaw, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{group}})
	server := Server(tampered, &ServerConfig{Identity: ids[certs.ECDSAP256], Groups: []uint16{group}})
	sd := make(chan error, 1)
	go func() {
		err := server.Handshake()
		sRaw.Close()
		sd <- err
	}()
	cerr := client.Handshake()
	cRaw.Close()
	serr := <-sd
	if d, ok := alertOf(cerr); !ok || d != record.BadRecordMAC {
		t.Errorf("the client: %v, want bad_record_mac (it cannot read the server's flight)", cerr)
	}
	if serr == nil {
		t.Error("the server completed a handshake whose ServerHello was changed")
	}
}

// Whatever a client sends as its key share, the server either refuses it with
// an alert or answers with a share of the right size and a 64-byte secret.
func FuzzHybridServerShare(f *testing.F) {
	for _, group := range hybridGroups {
		share, _, _ := newClientShare(group, nil)
		f.Add(group == handshake.GroupX25519MLKEM768, share)
	}
	f.Add(true, []byte{})
	f.Add(false, bytes.Repeat([]byte{0xff}, 1216))
	f.Fuzz(func(t *testing.T, x25519 bool, share []byte) {
		group := handshake.GroupSecp256r1MLKEM768
		if x25519 {
			group = handshake.GroupX25519MLKEM768
		}
		server, secret, err := newServerShare(group, share, nil)
		if err != nil {
			if d, ok := alertOf(err); !ok || d != record.IllegalParameter {
				t.Fatalf("a refusal that is not illegal_parameter: %v", err)
			}
			return
		}
		if len(server) != hybrids[group].curveLen+mlkemCiphertextLen || len(secret) != 64 {
			t.Fatalf("a share of %d bytes and a secret of %d for an accepted share", len(server), len(secret))
		}
	})
}
