package handshake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/Vasant18/Envelope/record"
)

func capturedServerHello(t testing.TB, name string) (record.Message, *ServerHello) {
	t.Helper()
	msg := capturedFirstMessage(t, filepath.Join("..", "testdata", "records", name), record.ServerHello)
	sh, err := ParseServerHello(msg.Body)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return msg, sh
}

func capturedFirstMessage(t testing.TB, path string, want record.HandshakeType) record.Message {
	t.Helper()
	msg := capturedMessageOfAnyType(t, path)
	if msg.Type != want {
		t.Fatalf("%s: first message is %v, want %v", path, msg.Type, want)
	}
	return msg
}

func baseServerHello(exts ...Extension) *ServerHello {
	sh := &ServerHello{
		LegacyVersion: VersionTLS12,
		SessionID:     bytes.Repeat([]byte{5}, 32),
		CipherSuite:   0x1301,
		Extensions:    exts,
	}
	for i := range sh.Random {
		sh.Random[i] = byte(100 + i)
	}
	return sh
}

func parseServer(t *testing.T, sh *ServerHello) (*ServerHello, error) {
	t.Helper()
	b, err := sh.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return ParseServerHello(b)
}

func TestHelloRetryRequestRandomIsTheHashOfItsName(t *testing.T) {
	want := "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c" // RFC 8446, section 4.1.3
	if got := hex.EncodeToString(HelloRetryRequestRandom[:]); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	sum := sha256.Sum256([]byte("HelloRetryRequest"))
	if sum != HelloRetryRequestRandom {
		t.Error("not SHA-256 of the string")
	}
}

func TestCapturedServerHellosRoundTrip(t *testing.T) {
	for _, name := range []string{"openssl41-tls13-hybrid-server.bin", "openssl41-tls13-x25519-server.bin", "openssl41-tls12-server.bin"} {
		msg, sh := capturedServerHello(t, name)
		got, err := sh.Marshal()
		if err != nil || !bytes.Equal(got, msg.Body) {
			t.Errorf("%s: re-encoded ServerHello differs (%v)", name, err)
		}
		m, err := sh.Message()
		if err != nil || !bytes.Equal(m.Raw, msg.Raw) {
			t.Errorf("%s: re-encoded message differs (%v)", name, err)
		}
		if sh.LegacyVersion != VersionTLS12 || sh.CompressionMethod != 0 || sh.IsHelloRetryRequest() {
			t.Errorf("%s: legacy version %#x, compression %d", name, sh.LegacyVersion, sh.CompressionMethod)
		}
		// A server that can do TLS 1.3 and is made to answer with TLS 1.2, as
		// here when the client asked for nothing newer, marks its random.
		v, marked := sh.DowngradeSentinel()
		if wantMark := name == "openssl41-tls12-server.bin"; marked != wantMark || (marked && v != VersionTLS12) {
			t.Errorf("%s: downgrade marker %v (%#x), want %v", name, marked, v, wantMark)
		}
	}
}

func TestCapturedServerHelloFields(t *testing.T) {
	_, x := capturedServerHello(t, "openssl41-tls13-x25519-server.bin")
	if x.SelectedVersion != VersionTLS13 || x.KeyShare == nil || x.KeyShare.Group != GroupX25519 || len(x.KeyShare.Data) != 32 {
		t.Errorf("x25519: version %#x key share %+v", x.SelectedVersion, x.KeyShare)
	}
	if x.CipherSuite != 0x1302 || len(x.SessionID) != 32 {
		t.Errorf("x25519: suite %#x, session id %d bytes", x.CipherSuite, len(x.SessionID))
	}

	// The hybrid reply is a 1088-byte ML-KEM ciphertext and a 32-byte X25519 key.
	_, h := capturedServerHello(t, "openssl41-tls13-hybrid-server.bin")
	if h.KeyShare == nil || h.KeyShare.Group != GroupX25519MLKEM768 || len(h.KeyShare.Data) != 1120 {
		t.Errorf("hybrid key share %+v", h.KeyShare)
	}

	// A TLS 1.2 ServerHello has no supported_versions and no key share.
	_, old := capturedServerHello(t, "openssl41-tls12-server.bin")
	if old.Has(ExtSupportedVersions) || old.KeyShare != nil || old.SelectedVersion != 0 {
		t.Errorf("TLS 1.2 reply: versions=%v key share=%v", old.Has(ExtSupportedVersions), old.KeyShare)
	}
}

func TestServerHelloEveryCutIsRefused(t *testing.T) {
	for _, name := range []string{"openssl41-tls13-hybrid-server.bin", "openssl41-tls13-x25519-server.bin", "openssl41-tls12-server.bin"} {
		msg, sh := capturedServerHello(t, name)
		body := msg.Body
		noExt := 2 + 32 + 1 + len(sh.SessionID) + 2 + 1
		for cut := 0; cut < len(body); cut++ {
			got, err := ParseServerHello(body[:cut])
			if err == nil {
				if !got.NoExtensions || cut != noExt {
					t.Fatalf("%s: cut at %d accepted", name, cut)
				}
				continue
			}
			wantAlert(t, err, record.DecodeError)
		}
	}
}

func TestServerHelloRules(t *testing.T) {
	sentinel := func(tail []byte) *ServerHello {
		sh := baseServerHello()
		copy(sh.Random[24:], tail)
		return sh
	}
	t.Run("downgrade markers", func(t *testing.T) {
		if v, ok := sentinel([]byte("DOWNGRD\x01")).DowngradeSentinel(); !ok || v != VersionTLS12 {
			t.Errorf("TLS 1.2 marker: %#x %v", v, ok)
		}
		if v, ok := sentinel([]byte("DOWNGRD\x00")).DowngradeSentinel(); !ok || v != VersionTLS11 {
			t.Errorf("TLS 1.1 marker: %#x %v", v, ok)
		}
		if _, ok := sentinel([]byte("DOWNGRD\x02")).DowngradeSentinel(); ok {
			t.Error("a marker with another last byte was accepted")
		}
		if _, ok := baseServerHello().DowngradeSentinel(); ok {
			t.Error("marker in an ordinary random")
		}
	})

	t.Run("extension sent twice", func(t *testing.T) {
		_, err := parseServer(t, baseServerHello(SelectedVersionExtension(0x0304), SelectedVersionExtension(0x0304)))
		wantAlert(t, err, record.IllegalParameter)
	})
	t.Run("selected version of 3 bytes", func(t *testing.T) {
		_, err := parseServer(t, baseServerHello(Extension{Type: ExtSupportedVersions, Data: []byte{3, 4, 0}}))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("key share with trailing bytes", func(t *testing.T) {
		e := ServerKeyShareExtension(GroupX25519, make([]byte, 32))
		e.Data = append(e.Data, 0)
		_, err := parseServer(t, baseServerHello(e))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("key share with an empty key", func(t *testing.T) {
		_, err := parseServer(t, baseServerHello(ServerKeyShareExtension(GroupX25519, nil)))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("key share with no group", func(t *testing.T) {
		_, err := parseServer(t, baseServerHello(Extension{Type: ExtKeyShare, Data: []byte{0}}))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("selected identity", func(t *testing.T) {
		sh, err := parseServer(t, baseServerHello(SelectedIdentityExtension(3)))
		if err != nil || sh.SelectedIdentity == nil || *sh.SelectedIdentity != 3 {
			t.Fatalf("%+v %v", sh, err)
		}
		_, err = parseServer(t, baseServerHello(Extension{Type: ExtPreSharedKey, Data: []byte{0}}))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("session id of 33 bytes", func(t *testing.T) {
		sh := baseServerHello()
		sh.SessionID = make([]byte, 33)
		b := rawHello(func(w *builder) {
			w.u16(sh.LegacyVersion)
			w.raw(sh.Random[:])
			w.vec8(func() { w.raw(sh.SessionID) })
			w.u16(sh.CipherSuite)
			w.u8(0)
		})
		_, err := ParseServerHello(b)
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("a byte after the extensions", func(t *testing.T) {
		b, _ := baseServerHello(SelectedVersionExtension(0x0304)).Marshal()
		_, err := ParseServerHello(append(b, 0))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("no extensions block", func(t *testing.T) {
		sh := baseServerHello()
		sh.NoExtensions = true
		got, err := parseServer(t, sh)
		if err != nil || !got.NoExtensions {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("unknown extensions are kept", func(t *testing.T) {
		got, err := parseServer(t, baseServerHello(Extension{Type: 0x4242, Data: []byte{1}}, SelectedVersionExtension(0x0304)))
		if err != nil || len(got.Extensions) != 2 || got.Extensions[0].Type != 0x4242 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("marshal refuses a session id of 33 bytes", func(t *testing.T) {
		sh := baseServerHello()
		sh.SessionID = make([]byte, 33)
		if _, err := sh.Marshal(); err == nil {
			t.Error("accepted")
		}
	})
}

func TestHelloRetryRequestKeyShareIsOnlyAGroup(t *testing.T) {
	hrr := baseServerHello(SelectedVersionExtension(0x0304), RetryKeyShareExtension(GroupSecp256r1),
		Extension{Type: ExtCookie, Data: []byte{0, 3, 'a', 'b', 'c'}})
	hrr.Random = HelloRetryRequestRandom
	got, err := parseServer(t, hrr)
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsHelloRetryRequest() || got.SelectedGroup != GroupSecp256r1 || got.KeyShare != nil || string(got.Cookie) != "abc" {
		t.Errorf("%+v", got)
	}

	// The same extension in an ordinary ServerHello is a malformed share.
	plain := baseServerHello(RetryKeyShareExtension(GroupSecp256r1))
	_, err = parseServer(t, plain)
	wantAlert(t, err, record.DecodeError)

	// And a full share in a HelloRetryRequest has bytes after the group.
	bad := baseServerHello(ServerKeyShareExtension(GroupX25519, make([]byte, 32)))
	bad.Random = HelloRetryRequestRandom
	_, err = parseServer(t, bad)
	wantAlert(t, err, record.DecodeError)
}

func TestParseServerHelloDoesNotAliasItsInput(t *testing.T) {
	b, _ := baseServerHello(SelectedVersionExtension(0x0304), ServerKeyShareExtension(GroupX25519, bytes.Repeat([]byte{9}, 32))).Marshal()
	sh, err := ParseServerHello(b)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = 0xff
	}
	if sh.SessionID[0] != 5 || sh.KeyShare.Data[0] != 9 || sh.SelectedVersion != 0x0304 {
		t.Error("the parsed ServerHello changed with its input")
	}
}

func FuzzParseServerHello(f *testing.F) {
	f.Add([]byte{})
	for _, sh := range []*ServerHello{
		baseServerHello(),
		baseServerHello(SelectedVersionExtension(0x0304), ServerKeyShareExtension(GroupX25519, make([]byte, 32))),
		baseServerHello(SelectedIdentityExtension(0)),
	} {
		b, err := sh.Marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	hrr := baseServerHello(RetryKeyShareExtension(GroupX25519))
	hrr.Random = HelloRetryRequestRandom
	b, _ := hrr.Marshal()
	f.Add(b)
	for _, name := range []string{"openssl41-tls13-hybrid-server.bin", "openssl41-tls13-x25519-server.bin", "openssl41-tls12-server.bin"} {
		msg, _ := capturedServerHello(f, name)
		f.Add(msg.Body)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		sh, err := ParseServerHello(in)
		if err != nil {
			return
		}
		out, err := sh.Marshal()
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("re-encoded to % x (%v), from % x", out, err, in)
		}
	})
}
