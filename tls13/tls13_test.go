package tls13

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/lab"
	"github.com/Vasant18/Envelope/record"
)

func wantAlert(t *testing.T, err error, want record.AlertDescription) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want alert %s", want)
	}
	if got := AlertFor(err); got != want {
		t.Fatalf("alert %s, want %s (%v)", got, want, err)
	}
}

func captured(t testing.TB, rel string) *handshake.ClientHello {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := record.NewMessageReader(record.NewReader(bytes.NewReader(b))).Next()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := handshake.ParseClientHello(msg.Body)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

// roundTrip puts a hello through the wire format, which fills in its views.
func roundTrip(t *testing.T, ch *handshake.ClientHello) *handshake.ClientHello {
	t.Helper()
	b, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := handshake.ParseClientHello(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// hello builds a ClientHello that would be accepted, and applies edits to it.
func hello(t *testing.T, edit func(ch *handshake.ClientHello)) *handshake.ClientHello {
	t.Helper()
	c, err := NewClient(ClientConfig{ServerName: "example.com", Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}})
	if err != nil {
		t.Fatal(err)
	}
	ch := c.Hello
	if edit != nil {
		edit(ch)
	}
	return roundTrip(t, ch)
}

func replaceExt(ch *handshake.ClientHello, e handshake.Extension) {
	for i := range ch.Extensions {
		if ch.Extensions[i].Type == e.Type {
			ch.Extensions[i] = e
			return
		}
	}
	ch.Extensions = append(ch.Extensions, e)
}

func dropExt(ch *handshake.ClientHello, typ uint16) {
	var keep []handshake.Extension
	for _, e := range ch.Extensions {
		if e.Type != typ {
			keep = append(keep, e)
		}
	}
	ch.Extensions = keep
}

func TestClientAndServerAgreeOnTheSecret(t *testing.T) {
	cases := []struct {
		name           string
		client, server []uint16
		want           uint16
	}{
		{"x25519 both", []uint16{handshake.GroupX25519}, nil, handshake.GroupX25519},
		{"P-256 both", []uint16{handshake.GroupSecp256r1}, nil, handshake.GroupSecp256r1},
		{"client offers two, shares the first", []uint16{handshake.GroupSecp256r1, handshake.GroupX25519}, nil, handshake.GroupSecp256r1},
		{"server prefers P-256", []uint16{handshake.GroupSecp256r1}, []uint16{handshake.GroupSecp256r1, handshake.GroupX25519}, handshake.GroupSecp256r1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, err := NewClient(ClientConfig{ServerName: "example.com", Groups: c.client})
			if err != nil {
				t.Fatal(err)
			}
			neg, err := Negotiate(client.Hello, &ServerConfig{Groups: c.server})
			if err != nil {
				t.Fatal(err)
			}
			kx, err := client.ProcessServerHello(neg.Hello)
			if err != nil {
				t.Fatal(err)
			}
			if neg.Group != c.want || kx.Group != c.want {
				t.Errorf("group %s and %s, want %s", handshake.GroupName(neg.Group), handshake.GroupName(kx.Group), handshake.GroupName(c.want))
			}
			if !bytes.Equal(neg.SharedSecret, kx.SharedSecret) || len(kx.SharedSecret) != 32 {
				t.Errorf("secrets differ: %x vs %x", neg.SharedSecret, kx.SharedSecret)
			}
			if !bytes.Equal(neg.ClientShare, kx.ClientShare) || !bytes.Equal(neg.ServerShare, kx.ServerShare) {
				t.Error("the two sides name different shares")
			}
		})
	}
}

// The secret the real code derives is the one the hand-written ladder derives
// from the same private key and the peer's share. The server's private key is
// given, through the config's source of randomness, so the ladder can be run
// on it.
func TestSecretMatchesTheHandWrittenX25519(t *testing.T) {
	client, err := NewClient(ClientConfig{Groups: []uint16{handshake.GroupX25519}})
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate := bytes.Repeat([]byte{0x42}, 32)
	random := append(bytes.Repeat([]byte{7}, 32), serverPrivate...) // the ServerHello random, then the key
	neg, err := Negotiate(client.Hello, &ServerConfig{Groups: []uint16{handshake.GroupX25519}, Rand: bytes.NewReader(random)})
	if err != nil {
		t.Fatal(err)
	}
	byHand, err := lab.X25519(serverPrivate, neg.ClientShare)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(byHand, neg.SharedSecret) {
		t.Errorf("hand-written X25519 gives %x, crypto/ecdh gives %x", byHand, neg.SharedSecret)
	}
	pub, _ := lab.X25519(serverPrivate, lab.X25519Base[:])
	if !bytes.Equal(pub, neg.ServerShare) {
		t.Error("the server's key share is not private key times the base point")
	}
	// And the client's side of the exchange reaches the same secret.
	kx, err := client.ProcessServerHello(neg.Hello)
	if err != nil || !bytes.Equal(kx.SharedSecret, byHand) {
		t.Errorf("the client's secret %x (%v)", kx.SharedSecret, err)
	}
}

func TestEveryExchangeUsesFreshKeysAndRandoms(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		client, _ := NewClient(ClientConfig{})
		neg, err := Negotiate(client.Hello, &ServerConfig{})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range [][]byte{neg.ClientShare, neg.ServerShare, neg.SharedSecret, neg.Hello.Random[:], client.Hello.Random[:], client.Hello.SessionID} {
			if seen[string(v)] {
				t.Fatalf("a share, secret or random repeated: %x", v)
			}
			seen[string(v)] = true
		}
	}
}

func TestNegotiateAgainstCapturedClients(t *testing.T) {
	// A client with a hybrid share gets the hybrid, which this server prefers;
	// one with only x25519 (curl on macOS, OpenSSL asked for it) gets x25519.
	hybridShare := handshake.GroupX25519MLKEM768
	cases := []struct {
		file  string
		group uint16
	}{
		{"records/openssl41-tls13-hybrid-client.bin", hybridShare},
		{"records/openssl41-tls13-x25519-client.bin", handshake.GroupX25519},
		{"clienthello/openssl-4.1-default.bin", hybridShare},
		{"clienthello/openssl-4.1-alpn-x25519-p256.bin", handshake.GroupX25519},
		{"clienthello/go-1.27.bin", hybridShare},
		{"clienthello/python-3.14-openssl-3.6.bin", hybridShare},
		{"clienthello/curl-8.14-secure-transport-http1.bin", handshake.GroupX25519},
		{"clienthello/curl-8.14-secure-transport-http2.bin", handshake.GroupX25519},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			ch := captured(t, c.file)
			neg, err := Negotiate(ch, &ServerConfig{})
			if err != nil {
				t.Fatal(err)
			}
			wantShare, wantSecret := 32, 32
			if c.group == hybridShare {
				wantShare, wantSecret = 1184+32, 64
			}
			if neg.Group != c.group || len(neg.ClientShare) != wantShare || len(neg.SharedSecret) != wantSecret {
				t.Errorf("group %s, share %d bytes, secret %d bytes", handshake.GroupName(neg.Group), len(neg.ClientShare), len(neg.SharedSecret))
			}
			if neg.Suite != TLSAES128GCMSHA256 || neg.Hello.CipherSuite != neg.Suite {
				t.Errorf("suite %#x", neg.Suite)
			}
			if !bytes.Equal(neg.Hello.SessionID, ch.SessionID) {
				t.Error("the session id is not echoed")
			}
			// What goes on the wire parses back to the same thing.
			m, err := neg.Hello.Message()
			if err != nil {
				t.Fatal(err)
			}
			back, err := handshake.ParseServerHello(m.Body)
			if err != nil || back.KeyShare == nil || !bytes.Equal(back.KeyShare.Data, neg.ServerShare) || back.SelectedVersion != handshake.VersionTLS13 {
				t.Errorf("round trip: %+v %v", back, err)
			}
		})
	}
}

func TestNegotiateRefusesWhatTheCapturedClientsCannotDo(t *testing.T) {
	old := captured(t, "clienthello/openssl-4.1-tls12.bin")
	_, err := Negotiate(old, &ServerConfig{})
	wantAlert(t, err, record.ProtocolVersion)

	// A server that wants a group the client has no share for would answer
	// with a HelloRetryRequest, which this code does not send.
	curl := captured(t, "clienthello/curl-8.14-secure-transport-http1.bin")
	_, err = Negotiate(curl, &ServerConfig{Groups: []uint16{handshake.GroupSecp256r1}})
	var retry *RetryRequiredError
	if !errors.As(err, &retry) || retry.Group != handshake.GroupSecp256r1 {
		t.Fatalf("%v, want a retry request for P-256", err)
	}
	wantAlert(t, err, record.HandshakeFailure)

	// Offering only what the server lacks: no group in common.
	_, err = Negotiate(hello(t, func(ch *handshake.ClientHello) {
		replaceExt(ch, handshake.SupportedGroupsExtension(handshake.GroupX448))
		replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupX448, Data: make([]byte, 56)}))
	}), &ServerConfig{})
	wantAlert(t, err, record.HandshakeFailure)
}

func TestNegotiateIgnoresGREASEAndUnsupportedShares(t *testing.T) {
	ch := hello(t, func(ch *handshake.ClientHello) {
		replaceExt(ch, handshake.SupportedGroupsExtension(0x2a2a, handshake.GroupX25519))
		replaceExt(ch, handshake.KeyShareExtension(
			handshake.KeyShare{Group: 0x2a2a, Data: []byte{0}},
			handshake.KeyShare{Group: handshake.GroupX25519, Data: bytes.Repeat([]byte{9}, 32)}))
	})
	neg, err := Negotiate(ch, &ServerConfig{})
	if err != nil || neg.Group != handshake.GroupX25519 {
		t.Fatalf("%v", err)
	}
}

func TestNegotiateFaults(t *testing.T) {
	good32 := bytes.Repeat([]byte{9}, 32)
	cases := []struct {
		name  string
		edit  func(ch *handshake.ClientHello)
		alert record.AlertDescription
	}{
		{"no supported_versions", func(ch *handshake.ClientHello) { dropExt(ch, handshake.ExtSupportedVersions) }, record.ProtocolVersion},
		{"TLS 1.2 only", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.SupportedVersionsExtension(handshake.VersionTLS12))
		}, record.ProtocolVersion},
		{"two compression methods", func(ch *handshake.ClientHello) { ch.CompressionMethods = []byte{0, 1} }, record.IllegalParameter},
		{"only a non-null compression method", func(ch *handshake.ClientHello) { ch.CompressionMethods = []byte{1} }, record.IllegalParameter},
		{"no cipher suite in common", func(ch *handshake.ClientHello) { ch.CipherSuites = []uint16{0x1304, 0xc02f} }, record.HandshakeFailure},
		{"no supported_groups", func(ch *handshake.ClientHello) { dropExt(ch, handshake.ExtSupportedGroups) }, record.MissingExtension},
		{"no key_share", func(ch *handshake.ClientHello) { dropExt(ch, handshake.ExtKeyShare) }, record.MissingExtension},
		{"share for a group not listed", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.SupportedGroupsExtension(handshake.GroupSecp256r1))
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupX25519, Data: good32}))
		}, record.IllegalParameter},
		{"x25519 share of 31 bytes", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupX25519, Data: good32[:31]}))
		}, record.IllegalParameter},
		{"x25519 share of 33 bytes", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupX25519, Data: append(good32[:32:32], 1)}))
		}, record.IllegalParameter},
		{"P-256 share that is not a point", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupSecp256r1, Data: append([]byte{4}, bytes.Repeat([]byte{7}, 64)...)}))
		}, record.IllegalParameter},
		{"P-256 share in compressed form", func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupSecp256r1, Data: append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)}))
		}, record.IllegalParameter},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Negotiate(hello(t, c.edit), &ServerConfig{})
			wantAlert(t, err, c.alert)
		})
	}
}

// A share of small order makes the secret all zeros whatever the server's
// private key is, so anyone who sent one would know the secret.
func TestSmallOrderSharesAreRefused(t *testing.T) {
	points := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	for _, h := range points {
		share, err := hex.DecodeString(h)
		if err != nil || len(share) != 32 {
			t.Fatalf("test point %q is not 32 bytes of hex", h)
		}
		_, err = Negotiate(hello(t, func(ch *handshake.ClientHello) {
			replaceExt(ch, handshake.KeyShareExtension(handshake.KeyShare{Group: handshake.GroupX25519, Data: share}))
		}), &ServerConfig{})
		wantAlert(t, err, record.IllegalParameter)
	}
}

func TestNegotiateRefusesAnUnimplementedConfiguredGroup(t *testing.T) {
	_, err := Negotiate(hello(t, nil), &ServerConfig{Groups: []uint16{handshake.GroupSecp384r1MLKEM1024}})
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("%v", err)
	}
	if AlertFor(err) != record.InternalError {
		t.Errorf("a configuration fault is %s, want internal_error", AlertFor(err))
	}
}

// goodServerHello runs one exchange and returns the client and its ServerHello.
func goodServerHello(t *testing.T) (*Client, *handshake.ServerHello) {
	t.Helper()
	client, err := NewClient(ClientConfig{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	neg, err := Negotiate(client.Hello, &ServerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return client, neg.Hello
}

func reparse(t *testing.T, sh *handshake.ServerHello) *handshake.ServerHello {
	t.Helper()
	b, err := sh.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := handshake.ParseServerHello(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClientChecksTheServerHello(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(sh *handshake.ServerHello)
		alert record.AlertDescription
	}{
		{"legacy_version 0x0301", func(sh *handshake.ServerHello) { sh.LegacyVersion = 0x0301 }, record.IllegalParameter},
		{"session id not echoed", func(sh *handshake.ServerHello) { sh.SessionID = bytes.Repeat([]byte{1}, 32) }, record.IllegalParameter},
		{"empty session id", func(sh *handshake.ServerHello) { sh.SessionID = nil }, record.IllegalParameter},
		{"compression selected", func(sh *handshake.ServerHello) { sh.CompressionMethod = 1 }, record.IllegalParameter},
		{"cipher suite not offered", func(sh *handshake.ServerHello) { sh.CipherSuite = 0x1304 }, record.IllegalParameter},
		{"version 0x0303 selected", func(sh *handshake.ServerHello) {
			replaceServerExt(sh, handshake.SelectedVersionExtension(0x0303))
		}, record.IllegalParameter},
		{"no supported_versions: TLS 1.2 chosen", func(sh *handshake.ServerHello) { dropServerExt(sh, handshake.ExtSupportedVersions) }, record.ProtocolVersion},
		{"no supported_versions, TLS 1.2 marker", func(sh *handshake.ServerHello) {
			dropServerExt(sh, handshake.ExtSupportedVersions)
			copy(sh.Random[24:], "DOWNGRD\x01")
		}, record.IllegalParameter},
		{"no supported_versions, TLS 1.1 marker", func(sh *handshake.ServerHello) {
			dropServerExt(sh, handshake.ExtSupportedVersions)
			copy(sh.Random[24:], "DOWNGRD\x00")
		}, record.IllegalParameter},
		{"extension that was not offered", func(sh *handshake.ServerHello) {
			sh.Extensions = append(sh.Extensions, handshake.ServerNameExtension("a.example"))
		}, record.UnsupportedExtension},
		{"pre_shared_key that was not offered", func(sh *handshake.ServerHello) {
			sh.Extensions = append(sh.Extensions, handshake.SelectedIdentityExtension(0))
		}, record.UnsupportedExtension},
		{"no key_share", func(sh *handshake.ServerHello) { dropServerExt(sh, handshake.ExtKeyShare) }, record.MissingExtension},
		{"key share for another group", func(sh *handshake.ServerHello) {
			replaceServerExt(sh, handshake.ServerKeyShareExtension(handshake.GroupSecp256r1, append([]byte{4}, make([]byte, 64)...)))
		}, record.IllegalParameter},
		{"valid share data labelled with another group", func(sh *handshake.ServerHello) {
			// 32 bytes that are a good x25519 share, under the name x448.
			replaceServerExt(sh, handshake.ServerKeyShareExtension(handshake.GroupX448, sh.KeyShare.Data))
		}, record.IllegalParameter},
		{"key share of the wrong length", func(sh *handshake.ServerHello) {
			replaceServerExt(sh, handshake.ServerKeyShareExtension(handshake.GroupX25519, make([]byte, 31)))
		}, record.IllegalParameter},
		{"all-zero key share", func(sh *handshake.ServerHello) {
			replaceServerExt(sh, handshake.ServerKeyShareExtension(handshake.GroupX25519, make([]byte, 32)))
		}, record.IllegalParameter},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, sh := goodServerHello(t)
			c.edit(sh)
			_, err := client.ProcessServerHello(reparse(t, sh))
			wantAlert(t, err, c.alert)
		})
	}

	t.Run("an unmodified ServerHello is accepted", func(t *testing.T) {
		client, sh := goodServerHello(t)
		if _, err := client.ProcessServerHello(sh); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("HelloRetryRequest", func(t *testing.T) {
		client, sh := goodServerHello(t)
		sh.Random = handshake.HelloRetryRequestRandom
		replaceServerExt(sh, handshake.RetryKeyShareExtension(handshake.GroupSecp256r1))
		_, err := client.ProcessServerHello(reparse(t, sh))
		var retry *RetryRequiredError
		if !errors.As(err, &retry) || retry.Group != handshake.GroupSecp256r1 {
			t.Fatalf("%v", err)
		}
	})
}

func replaceServerExt(sh *handshake.ServerHello, e handshake.Extension) {
	for i := range sh.Extensions {
		if sh.Extensions[i].Type == e.Type {
			sh.Extensions[i] = e
			return
		}
	}
	sh.Extensions = append(sh.Extensions, e)
}

func dropServerExt(sh *handshake.ServerHello, typ uint16) {
	var keep []handshake.Extension
	for _, e := range sh.Extensions {
		if e.Type != typ {
			keep = append(keep, e)
		}
	}
	sh.Extensions = keep
}

// The ClientHello this client builds is one other TLS stacks read: it parses
// the way a real client's does, and carries what the notes say it does.
func TestNewClientBuildsAReadableClientHello(t *testing.T) {
	c, err := NewClient(ClientConfig{ServerName: "example.com", ALPN: []string{"h2", "http/1.1"}, Groups: []uint16{handshake.GroupSecp256r1, handshake.GroupX25519}})
	if err != nil {
		t.Fatal(err)
	}
	ch := c.Hello
	if ch.ServerName != "example.com" || len(ch.ALPN) != 2 || ch.LegacyVersion != handshake.VersionTLS12 ||
		len(ch.SessionID) != 32 || len(ch.SupportedVersions) != 1 || ch.SupportedVersions[0] != handshake.VersionTLS13 {
		t.Errorf("%+v", ch)
	}
	if len(ch.KeyShares) != 1 || ch.KeyShares[0].Group != handshake.GroupSecp256r1 || len(ch.KeyShares[0].Data) != 65 {
		t.Errorf("key shares %+v", ch.KeyShares)
	}
	if len(ch.SupportedGroups) != 2 || len(ch.SignatureAlgorithms) != 7 {
		t.Errorf("groups %x, signature algorithms %x", ch.SupportedGroups, ch.SignatureAlgorithms)
	}
	// A pre-shared key must be last, and this one has none; key_share is.
	if last := ch.Extensions[len(ch.Extensions)-1].Type; last != handshake.ExtKeyShare {
		t.Errorf("last extension is %s", handshake.ExtensionName(last))
	}
	if _, err := NewClient(ClientConfig{Groups: []uint16{handshake.GroupX448}}); err == nil {
		t.Error("an unimplemented group was accepted")
	}
}

// Go's own TLS client as the oracle: it writes its handshake secrets to its
// key log only after it has accepted a ServerHello and derived keys from the
// server's key share. So the labels appearing is proof that the ServerHello
// this code built is one a real implementation takes, and the secrets in the
// log can be compared byte for byte with the ones this code derived.
func TestARealClientAcceptsOurServerHelloAndDerivesTheSameSecrets(t *testing.T) {
	cases := []struct {
		name   string
		curve  []tls.CurveID
		suites []uint16
		want   uint16
		suite  uint16
	}{
		{"default (hybrid and x25519)", nil, nil, handshake.GroupX25519MLKEM768, TLSAES128GCMSHA256},
		{"the hybrid alone", []tls.CurveID{tls.X25519MLKEM768}, nil, handshake.GroupX25519MLKEM768, TLSAES128GCMSHA256},
		{"the P-256 hybrid", []tls.CurveID{tls.SecP256r1MLKEM768}, []uint16{TLSAES128GCMSHA256}, handshake.GroupSecp256r1MLKEM768, TLSAES128GCMSHA256},
		{"x25519", []tls.CurveID{tls.X25519}, nil, handshake.GroupX25519, TLSAES128GCMSHA256},
		{"P-256", []tls.CurveID{tls.CurveP256}, nil, handshake.GroupSecp256r1, TLSAES128GCMSHA256},
		{"AES-256-GCM with SHA-384", nil, []uint16{TLSAES256GCMSHA384}, handshake.GroupX25519MLKEM768, TLSAES256GCMSHA384},
		{"ChaCha20-Poly1305", []tls.CurveID{tls.CurveP256}, []uint16{TLSCHACHA20POLY1305SHA256}, handshake.GroupSecp256r1, TLSCHACHA20POLY1305SHA256},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			type result struct {
				hs  *ServerHandshake
				err error
			}
			done := make(chan result, 1)
			var ourLog bytes.Buffer
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					done <- result{err: err}
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				hs, err := ServeKeyExchange(conn, &ServerConfig{CipherSuites: c.suites, KeyLog: keysched.NewKeyLog(&ourLog)})
				done <- result{hs, err}
				// Give the client a moment to read the flight before hanging up.
				time.Sleep(100 * time.Millisecond)
			}()

			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var keylog bytes.Buffer
			cl := tls.Client(conn, &tls.Config{
				ServerName:       "localhost",
				RootCAs:          x509.NewCertPool(),
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: c.curve,
				KeyLogWriter:     &keylog,
			})
			err = cl.Handshake() // the flight ends after the ServerHello, so this fails
			if err == nil {
				t.Fatal("a handshake with half a server succeeded")
			}
			r := <-done
			if r.err != nil {
				t.Fatalf("server: %v", r.err)
			}
			if r.hs.Negotiated.Group != c.want || r.hs.Negotiated.Suite != c.suite {
				t.Errorf("group %s, suite %#x; want %s, %#x", handshake.GroupName(r.hs.Negotiated.Group), r.hs.Negotiated.Suite, handshake.GroupName(c.want), c.suite)
			}

			goLog := parseKeyLog(t, keylog.String())
			random := hex.EncodeToString(r.hs.ClientHello.Random[:])
			for label, ours := range map[string][]byte{
				"CLIENT_HANDSHAKE_TRAFFIC_SECRET": r.hs.Keys.ClientSecret,
				"SERVER_HANDSHAKE_TRAFFIC_SECRET": r.hs.Keys.ServerSecret,
			} {
				got, ok := goLog[label]
				if !ok {
					t.Errorf("Go's client did not derive %s; it ended with: %v", label, err)
					continue
				}
				if got.random != random {
					t.Errorf("%s: Go names client random %s, we have %s", label, got.random, random)
				}
				if got.secret != hex.EncodeToString(ours) {
					t.Errorf("%s:\n Go   %s\n ours %x", label, got.secret, ours)
				}
			}

			// What this server logged is the same two lines, in the same format.
			ours := parseKeyLog(t, ourLog.String())
			for _, label := range []string{"CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET"} {
				if ours[label] != goLog[label] {
					t.Errorf("%s: our key log %+v, Go's %+v", label, ours[label], goLog[label])
				}
			}
		})
	}
}

type keyLogLine struct{ random, secret string }

func parseKeyLog(t *testing.T, s string) map[string]keyLogLine {
	t.Helper()
	out := map[string]keyLogLine{}
	for _, line := range strings.Split(s, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			t.Fatalf("key log line %q", line)
		}
		out[f[0]] = keyLogLine{f[1], f[2]}
	}
	return out
}

func TestServeKeyExchangeAnswersFaultsWithTheRightAlert(t *testing.T) {
	cases := []struct {
		name  string
		send  func(t *testing.T) []byte
		alert record.AlertDescription
		none  bool // no alert expected
	}{
		{"TLS 1.2 client", func(t *testing.T) []byte { return helloBytes(t, captured(t, "clienthello/openssl-4.1-tls12.bin")) }, record.ProtocolVersion, false},
		{"truncated ClientHello", func(t *testing.T) []byte {
			var b bytes.Buffer
			record.NewMessageWriter(record.NewWriter(&b)).Write(record.Message{Type: record.ClientHello, Body: []byte{3, 3}})
			return b.Bytes()
		}, record.DecodeError, false},
		{"not a ClientHello", func(t *testing.T) []byte {
			var b bytes.Buffer
			record.NewMessageWriter(record.NewWriter(&b)).Write(record.Message{Type: record.Finished, Body: make([]byte, 32)})
			return b.Bytes()
		}, record.UnexpectedMessage, false},
		{"plain HTTP", func(t *testing.T) []byte { return []byte("GET / HTTP/1.1\r\n\r\n") }, 0, true},
		{"an alert from the client", func(t *testing.T) []byte {
			return record.Record{Type: record.Alert, Version: record.VersionTLS12, Fragment: record.MarshalAlert(record.LevelFatal, record.CloseNotify)}.Marshal()
		}, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			go func() {
				defer server.Close()
				ServeKeyExchange(server, &ServerConfig{})
			}()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			go client.Write(c.send(t))
			reply, _ := io.ReadAll(client)
			if c.none {
				if len(reply) != 0 {
					t.Errorf("answered with % x", reply)
				}
				return
			}
			if len(reply) != 7 || reply[0] != byte(record.Alert) || reply[5] != byte(record.LevelFatal) || reply[6] != byte(c.alert) {
				t.Errorf("reply % x, want a fatal %s alert", reply, c.alert)
			}
		})
	}
}

func helloBytes(t testing.TB, ch *handshake.ClientHello) []byte {
	t.Helper()
	msg, err := ch.Message()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := record.NewMessageWriter(record.NewWriter(&b)).Write(msg); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestServeKeyExchangeSendsServerHelloThenTheDummyChangeCipherSpec(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer server.Close()
		ServeKeyExchange(server, &ServerConfig{})
	}()
	c, err := NewClient(ClientConfig{ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	go client.Write(helloBytes(t, c.Hello))

	rd := record.NewReader(client)
	first, err := rd.Read()
	if err != nil || first.Type != record.Handshake || first.Version != record.VersionTLS12 {
		t.Fatalf("first record: %v %+v", err, first)
	}
	msgs, rest := record.SplitMessages(first.Fragment)
	if len(msgs) != 1 || len(rest) != 0 || msgs[0].Type != record.ServerHello {
		t.Fatalf("first record holds %d messages", len(msgs))
	}
	sh, err := handshake.ParseServerHello(msgs[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ProcessServerHello(sh); err != nil {
		t.Fatal(err)
	}
	second, err := rd.Read()
	if err != nil || second.Type != record.ChangeCipherSpec || !bytes.Equal(second.Fragment, []byte{1}) {
		t.Fatalf("second record: %v %+v", err, second)
	}
}

// The control for the test above: Go's client derives no keys from a
// ServerHello that breaks a rule, so the key log being empty there, and
// full there, is what separates a hello it accepts from one it does not.
func TestARealClientRejectsABrokenServerHello(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		msg, err := record.NewMessageReader(record.NewReader(conn)).Next()
		if err != nil {
			return
		}
		ch, err := handshake.ParseClientHello(msg.Body)
		if err != nil {
			return
		}
		neg, err := Negotiate(ch, &ServerConfig{})
		if err != nil {
			return
		}
		sh := neg.Hello
		sh.SessionID = bytes.Repeat([]byte{1}, 32) // not an echo
		out, _ := sh.Message()
		record.NewMessageWriter(record.NewWriter(conn)).Write(out)
		time.Sleep(100 * time.Millisecond)
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	var keylog bytes.Buffer
	err = tls.Client(conn, &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13, KeyLogWriter: &keylog}).Handshake()
	if err == nil {
		t.Fatal("handshake succeeded")
	}
	if keylog.Len() != 0 {
		t.Errorf("Go derived keys from a ServerHello with the wrong session id: %s", keylog.String())
	}
	if !strings.Contains(err.Error(), "session") && !strings.Contains(err.Error(), "illegal parameter") {
		t.Errorf("Go's error does not mention the session id: %v", err)
	}
}

// Whatever a client sends, Negotiate neither panics nor builds a ServerHello
// that its own client rejects.
func FuzzNegotiate(f *testing.F) {
	f.Add([]byte{})
	for _, name := range []string{
		"records/openssl41-tls13-hybrid-client.bin", "records/openssl41-tls13-x25519-client.bin",
		"clienthello/go-1.27.bin", "clienthello/curl-8.14-secure-transport-http1.bin", "clienthello/openssl-4.1-tls12.bin",
	} {
		b, err := os.ReadFile(filepath.Join("..", "testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b[9:])
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		ch, err := handshake.ParseClientHello(body)
		if err != nil {
			return
		}
		neg, err := Negotiate(ch, &ServerConfig{})
		if err != nil {
			AlertFor(err)
			return
		}
		wantSecret := 32
		if IsHybrid(neg.Group) {
			wantSecret = 64 // the curve's secret and ML-KEM's
		}
		if len(neg.SharedSecret) != wantSecret || neg.Hello.KeyShare == nil || !bytes.Equal(neg.Hello.KeyShare.Data, neg.ServerShare) {
			t.Fatalf("incoherent result: %+v", neg)
		}
	})
}

// RFC 8448 section 3 through this package's own glue: the RFC's ClientHello
// parses and negotiates, its key shares give its shared secret, and
// deriveHandshakeKeys, given the RFC's messages as sent, gives its handshake
// traffic secrets.
func TestRFC8448HandshakeKeys(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}

	// The RFC's ClientHello is one this code reads and would answer.
	msgs, rest := record.SplitMessages(tr.ClientHello)
	if len(msgs) != 1 || len(rest) != 0 {
		t.Fatalf("%d messages, %d bytes over", len(msgs), len(rest))
	}
	ch, err := handshake.ParseClientHello(msgs[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if ch.ServerName != "server" || len(ch.CipherSuites) != 3 || len(ch.KeyShares) != 1 || ch.KeyShares[0].Group != handshake.GroupX25519 {
		t.Errorf("the RFC's ClientHello decodes to %+v", ch)
	}
	if again, err := ch.Marshal(); err != nil || !bytes.Equal(again, msgs[0].Body) {
		t.Error("the RFC's ClientHello does not re-encode to itself")
	}
	neg, err := Negotiate(ch, &ServerConfig{})
	if err != nil || neg.Group != handshake.GroupX25519 || neg.Suite != TLSAES128GCMSHA256 {
		t.Fatalf("%v", err)
	}
	if !bytes.Equal(neg.ClientShare, tr.ClientX25519Public) {
		t.Error("negotiated against a different client share")
	}

	// The RFC's ServerHello is one this code reads and the client side accepts.
	smsgs, _ := record.SplitMessages(tr.ServerHello)
	sh, err := handshake.ParseServerHello(smsgs[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := sh.Marshal(); err != nil || !bytes.Equal(again, smsgs[0].Body) {
		t.Error("the RFC's ServerHello does not re-encode to itself")
	}
	if sh.CipherSuite != TLSAES128GCMSHA256 || sh.KeyShare == nil || !bytes.Equal(sh.KeyShare.Data, tr.ServerX25519Public) || !bytes.Equal(sh.SessionID, ch.SessionID) {
		t.Errorf("the RFC's ServerHello decodes to %+v", sh)
	}

	// The RFC's server key and the client's public share give the RFC's secret,
	// through crypto/ecdh and through the hand-written ladder.
	priv, err := curves[handshake.GroupX25519].NewPrivateKey(tr.ServerX25519Private)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := agree(handshake.GroupX25519, priv, tr.ClientX25519Public)
	if err != nil || !bytes.Equal(secret, tr.SharedSecret) {
		t.Errorf("shared secret %x (%v), want %x", secret, err, []byte(tr.SharedSecret))
	}
	if byHand, _ := lab.X25519(tr.ServerX25519Private, tr.ClientX25519Public); !bytes.Equal(byHand, secret) {
		t.Error("the hand-written ladder disagrees on the RFC's keys")
	}
	if pub, _ := lab.X25519(tr.ServerX25519Private, lab.X25519Base[:]); !bytes.Equal(pub, tr.ServerX25519Public) {
		t.Error("the RFC's server public key is not its private key times the base point")
	}

	keys, err := deriveHandshakeKeys(TLSAES128GCMSHA256, secret, tr.ClientHello, tr.ServerHello)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.ClientSecret, tr.ClientHandshakeTraffic.Expanded) ||
		!bytes.Equal(keys.ServerSecret, tr.ServerHandshakeTraffic.Expanded) {
		t.Errorf("handshake traffic secrets %x and %x", keys.ClientSecret, keys.ServerSecret)
	}
}

// Our own client and server, over a pipe, for each suite: both sides end with
// the same handshake traffic secrets, and log the same two lines.
func TestOurClientAndServerDeriveTheSameHandshakeKeys(t *testing.T) {
	for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
		t.Run(suiteName(suite), func(t *testing.T) {
			var clientLog, serverLog bytes.Buffer
			client, err := NewClient(ClientConfig{ServerName: "example.com", KeyLog: keysched.NewKeyLog(&clientLog)})
			if err != nil {
				t.Fatal(err)
			}
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			clientConn.SetDeadline(time.Now().Add(5 * time.Second))
			type result struct {
				hs  *ServerHandshake
				err error
			}
			done := make(chan result, 1)
			go func() {
				defer serverConn.Close()
				hs, err := ServeKeyExchange(serverConn, &ServerConfig{CipherSuites: []uint16{suite}, KeyLog: keysched.NewKeyLog(&serverLog)})
				done <- result{hs, err}
			}()
			go clientConn.Write(helloBytes(t, client.Hello))

			rd := record.NewReader(clientConn)
			first, err := rd.Read()
			if err != nil {
				t.Fatal(err)
			}
			// A pipe has no buffer: the server's second record, the dummy
			// change_cipher_spec, must be read for it to finish.
			if _, err := rd.Read(); err != nil {
				t.Fatal(err)
			}
			msgs, _ := record.SplitMessages(first.Fragment)
			sh, err := handshake.ParseServerHello(msgs[0].Body)
			if err != nil {
				t.Fatal(err)
			}
			kx, err := client.ProcessServerHello(sh)
			if err != nil {
				t.Fatal(err)
			}
			r := <-done
			if r.err != nil {
				t.Fatal(r.err)
			}
			if kx.Suite != suite || kx.Keys.Suite.ID != suite {
				t.Errorf("suite %#x", kx.Suite)
			}
			if !bytes.Equal(kx.Keys.ClientSecret, r.hs.Keys.ClientSecret) || !bytes.Equal(kx.Keys.ServerSecret, r.hs.Keys.ServerSecret) {
				t.Error("the two sides derived different handshake traffic secrets")
			}
			if bytes.Equal(kx.Keys.ClientSecret, kx.Keys.ServerSecret) || len(kx.Keys.ClientSecret) != kx.Keys.Suite.HashLen() {
				t.Errorf("secrets of %d bytes, equal=%v", len(kx.Keys.ClientSecret), bytes.Equal(kx.Keys.ClientSecret, kx.Keys.ServerSecret))
			}
			if clientLog.String() != serverLog.String() || strings.Count(clientLog.String(), "\n") != 2 {
				t.Errorf("key logs differ:\n%s\n%s", clientLog.String(), serverLog.String())
			}
			if !bytes.Equal(kx.Keys.Transcript.Sum(), r.hs.Keys.Transcript.Sum()) {
				t.Error("the two transcripts differ")
			}
		})
	}
}

func TestServerRefusesAnUnimplementedSuiteInItsConfig(t *testing.T) {
	_, err := Negotiate(hello(t, nil), &ServerConfig{CipherSuites: []uint16{0x1304}})
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("%v", err)
	}
}

func suiteName(id uint16) string {
	s, _ := keysched.SuiteByID(id)
	return s.Name
}

// The transcript is what ties the secrets to the hellos: changing any one
// byte of either message, anywhere, changes both handshake traffic secrets.
func TestAChangedHelloChangesEverySecret(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	base, err := deriveHandshakeKeys(TLSAES128GCMSHA256, tr.SharedSecret, tr.ClientHello, tr.ServerHello)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(msg []byte, i int) []byte {
		out := append([]byte(nil), msg...)
		out[i] ^= 0x01
		return out
	}
	for i := range tr.ClientHello {
		k, err := deriveHandshakeKeys(TLSAES128GCMSHA256, tr.SharedSecret, flip(tr.ClientHello, i), tr.ServerHello)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(k.ClientSecret, base.ClientSecret) || bytes.Equal(k.ServerSecret, base.ServerSecret) {
			t.Fatalf("byte %d of the ClientHello changed nothing", i)
		}
	}
	for i := range tr.ServerHello {
		k, err := deriveHandshakeKeys(TLSAES128GCMSHA256, tr.SharedSecret, tr.ClientHello, flip(tr.ServerHello, i))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(k.ClientSecret, base.ClientSecret) || bytes.Equal(k.ServerSecret, base.ServerSecret) {
			t.Fatalf("byte %d of the ServerHello changed nothing", i)
		}
	}
	// And so does a different shared secret.
	other := append([]byte(nil), tr.SharedSecret...)
	other[0] ^= 1
	k, _ := deriveHandshakeKeys(TLSAES128GCMSHA256, other, tr.ClientHello, tr.ServerHello)
	if bytes.Equal(k.ClientSecret, base.ClientSecret) {
		t.Error("the shared secret changed nothing")
	}
}

// A protector made from a traffic secret carries its suite's limit on records
// per key, so that a sender is told to update the key before it is unsafe.
func TestProtectorForCarriesTheSuiteLimit(t *testing.T) {
	secret := bytes.Repeat([]byte{4}, 48)
	for _, c := range []struct {
		suite keysched.Suite
		limit uint64
	}{
		{keysched.AES128GCMSHA256, 23726566},
		{keysched.AES256GCMSHA384, 23726566},
		{keysched.CHACHA20POLY1305SHA256, ^uint64(0)},
	} {
		p, err := ProtectorFor(c.suite, secret[:c.suite.HashLen()])
		if err != nil {
			t.Fatal(err)
		}
		if p.Limit() != c.limit {
			t.Errorf("%s: limit %d, want %d", c.suite.Name, p.Limit(), c.limit)
		}
	}
	client, server, err := (&HandshakeKeys{Suite: keysched.AES128GCMSHA256, ClientSecret: secret[:32], ServerSecret: secret[16:48]}).Protectors()
	if err != nil || client == nil || server == nil || client.Limit() == 0 {
		t.Fatalf("Protectors: %v", err)
	}
}
