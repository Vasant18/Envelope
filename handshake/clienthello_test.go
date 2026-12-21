package handshake

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/Envelope/record"
)

// capturedHello reads the first handshake message of a saved record stream.
func capturedMessageOfAnyType(t testing.TB, path string) record.Message {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := record.NewMessageReader(record.NewReader(bytes.NewReader(b))).Next()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return msg
}

func capturedMessage(t testing.TB, path string) record.Message {
	t.Helper()
	msg := capturedMessageOfAnyType(t, path)
	if msg.Type != record.ClientHello {
		t.Fatalf("%s: first message is %v", path, msg.Type)
	}
	return msg
}

func capturedHello(t testing.TB, path string) *ClientHello {
	t.Helper()
	ch, err := ParseClientHello(capturedMessage(t, path).Body)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return ch
}

func allCaptures(t testing.TB) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{
		filepath.Join("..", "testdata", "clienthello", "*.bin"),
		filepath.Join("..", "testdata", "records", "*-client.bin"),
	} {
		m, err := filepath.Glob(pattern)
		if err != nil || len(m) == 0 {
			t.Fatalf("no captures match %s", pattern)
		}
		files = append(files, m...)
	}
	return files
}

func wantAlert(t *testing.T, err error, want record.AlertDescription) {
	t.Helper()
	var e *record.Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not a *record.Error", err)
	}
	if e.Alert != want {
		t.Fatalf("alert %s, want %s (%v)", e.Alert, want, err)
	}
}

// A baseline ClientHello that every mutation below starts from.
func baseHello(exts ...Extension) *ClientHello {
	ch := &ClientHello{
		LegacyVersion:      VersionTLS12,
		SessionID:          bytes.Repeat([]byte{7}, 32),
		CipherSuites:       []uint16{0x1301, 0x1302},
		CompressionMethods: []byte{0},
		Extensions:         exts,
	}
	for i := range ch.Random {
		ch.Random[i] = byte(i)
	}
	return ch
}

func mustMarshal(t *testing.T, ch *ClientHello) []byte {
	t.Helper()
	b, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEveryCapturedClientHelloRoundTripsToTheSameBytes(t *testing.T) {
	for _, path := range allCaptures(t) {
		msg := capturedMessage(t, path)
		ch, err := ParseClientHello(msg.Body)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		got, err := ch.Marshal()
		if err != nil || !bytes.Equal(got, msg.Body) {
			t.Errorf("%s: re-encoded ClientHello differs (%v)", path, err)
		}
		m, err := ch.Message()
		if err != nil || !bytes.Equal(m.Raw, msg.Raw) {
			t.Errorf("%s: re-encoded message differs (%v)", path, err)
		}
	}
}

func TestAllCapturedClientsFollowTheFrozenFields(t *testing.T) {
	for _, path := range allCaptures(t) {
		ch := capturedHello(t, path)
		name := filepath.Base(path)
		if ch.LegacyVersion != VersionTLS12 {
			t.Errorf("%s: legacy_version %#x", name, ch.LegacyVersion)
		}
		if !bytes.Equal(ch.CompressionMethods, []byte{0}) {
			t.Errorf("%s: compression %v", name, ch.CompressionMethods)
		}
		if ch.ServerName != "localhost" {
			t.Errorf("%s: server name %q", name, ch.ServerName)
		}
		if ch.Random == [32]byte{} {
			t.Errorf("%s: random is all zero", name)
		}
	}
}

func TestOpenSSL41OffersTheHybridFirst(t *testing.T) {
	// Restricted to TLS 1.3: three suites, one version.
	ch := capturedHello(t, filepath.Join("..", "testdata", "records", "openssl41-tls13-hybrid-client.bin"))
	if len(ch.SessionID) != 32 {
		t.Errorf("session id of %d bytes", len(ch.SessionID))
	}
	if got := ch.CipherSuites; len(got) != 3 || got[0] != 0x1302 || got[1] != 0x1303 || got[2] != 0x1301 {
		t.Errorf("cipher suites %x", got)
	}
	if len(ch.SupportedVersions) != 1 || ch.SupportedVersions[0] != VersionTLS13 {
		t.Errorf("supported versions %x", ch.SupportedVersions)
	}
	if ch.SupportedGroups[0] != GroupX25519MLKEM768 {
		t.Errorf("first group %s", GroupName(ch.SupportedGroups[0]))
	}
	// X25519MLKEM768: a 1184-byte ML-KEM-768 public key and a 32-byte X25519 key.
	if len(ch.KeyShares) != 2 || ch.KeyShares[0].Group != GroupX25519MLKEM768 || len(ch.KeyShares[0].Data) != 1216 ||
		ch.KeyShares[1].Group != GroupX25519 || len(ch.KeyShares[1].Data) != 32 {
		t.Errorf("key shares %+v", ch.KeyShares)
	}
	if len(ch.ALPN) != 0 {
		t.Errorf("ALPN %q", ch.ALPN)
	}

	// Unrestricted: TLS 1.2 is offered too, with its 27 older suites after the
	// three TLS 1.3 ones, and the key shares are the same.
	def := capturedHello(t, filepath.Join("..", "testdata", "clienthello", "openssl-4.1-default.bin"))
	if len(def.CipherSuites) != 30 || def.CipherSuites[0] != 0x1302 || def.CipherSuites[3] != 0xc02c {
		t.Errorf("default cipher suites %x", def.CipherSuites)
	}
	if len(def.SupportedVersions) != 2 || def.SupportedVersions[0] != VersionTLS13 || def.SupportedVersions[1] != VersionTLS12 {
		t.Errorf("default versions %x", def.SupportedVersions)
	}
	if len(def.KeyShares) != 2 || def.KeyShares[0].Group != GroupX25519MLKEM768 {
		t.Errorf("default key shares %+v", def.KeyShares)
	}
}

func TestCapturedClientsDiffer(t *testing.T) {
	dir := filepath.Join("..", "testdata", "clienthello")

	curl1 := capturedHello(t, filepath.Join(dir, "curl-8.14-secure-transport-http1.bin"))
	curl2 := capturedHello(t, filepath.Join(dir, "curl-8.14-secure-transport-http2.bin"))
	if string(curl1.ALPN[0]) != "http/1.1" || string(curl2.ALPN[0]) != "h2" {
		t.Errorf("curl ALPN %q and %q", curl1.ALPN, curl2.ALPN)
	}
	if len(curl1.CipherSuites) != 49 || len(curl1.SupportedVersions) != 4 {
		t.Errorf("curl offers %d suites and %d versions", len(curl1.CipherSuites), len(curl1.SupportedVersions))
	}
	if len(curl1.KeyShares) != 1 || curl1.KeyShares[0].Group != GroupX25519 {
		t.Errorf("curl key shares %+v", curl1.KeyShares)
	}

	goHello := capturedHello(t, filepath.Join(dir, "go-1.27.bin"))
	if goHello.Extensions[0].Type != ExtServerName || len(goHello.CipherSuites) != 13 ||
		len(goHello.ALPN) != 2 || string(goHello.ALPN[0]) != "h2" || string(goHello.ALPN[1]) != "http/1.1" {
		t.Errorf("Go client: first extension %s, %d suites, ALPN %q", ExtensionName(goHello.Extensions[0].Type), len(goHello.CipherSuites), goHello.ALPN)
	}
	if !goHello.Has(ExtStatusRequest) || !goHello.Has(ExtRenegotiationInfo) || goHello.Has(ExtPSKKeyExchangeModes) {
		t.Error("Go client extensions are not what the capture shows")
	}

	py := capturedHello(t, filepath.Join(dir, "python-3.14-openssl-3.6.bin"))
	if string(py.ALPN[0]) != "h2" || len(py.CipherSuites) != 17 {
		t.Errorf("Python: ALPN %q, %d suites", py.ALPN, len(py.CipherSuites))
	}

	// A client limited to TLS 1.2 sends neither supported_versions nor a key share.
	old := capturedHello(t, filepath.Join(dir, "openssl-4.1-tls12.bin"))
	if old.Has(ExtSupportedVersions) || old.Has(ExtKeyShare) || len(old.CipherSuites) != 27 {
		t.Errorf("TLS 1.2 client: versions=%v key_share=%v suites=%d", old.Has(ExtSupportedVersions), old.Has(ExtKeyShare), len(old.CipherSuites))
	}

	groups := capturedHello(t, filepath.Join(dir, "openssl-4.1-alpn-x25519-p256.bin"))
	if len(groups.SupportedGroups) != 2 || groups.SupportedGroups[0] != GroupX25519 || groups.SupportedGroups[1] != GroupSecp256r1 || len(groups.KeyShares) != 1 {
		t.Errorf("-groups X25519:P-256 gave %x with %d shares", groups.SupportedGroups, len(groups.KeyShares))
	}
}

func TestEveryCutIsRefusedWithDecodeError(t *testing.T) {
	for _, path := range allCaptures(t) {
		body := capturedMessage(t, path).Body
		full := capturedHello(t, path)
		for cut := 0; cut < len(body); cut++ {
			ch, err := ParseClientHello(body[:cut])
			if err == nil {
				// The one legal cut: right after the compression methods,
				// where a message without extensions ends.
				if !ch.NoExtensions {
					t.Fatalf("%s: cut at %d of %d accepted with extensions", filepath.Base(path), cut, len(body))
				}
				if want := 2 + 32 + 1 + len(full.SessionID) + 2 + 2*len(full.CipherSuites) + 1 + len(full.CompressionMethods); cut != want {
					t.Fatalf("%s: cut at %d accepted, only %d is legal", filepath.Base(path), cut, want)
				}
				continue
			}
			wantAlert(t, err, record.DecodeError)
		}
	}
}

func TestParseDoesNotAliasItsInput(t *testing.T) {
	body := mustMarshal(t, baseHello(ServerNameExtension("example.com"), ALPNExtension("h2")))
	ch, err := ParseClientHello(body)
	if err != nil {
		t.Fatal(err)
	}
	for i := range body {
		body[i] = 0xff
	}
	if ch.ServerName != "example.com" || string(ch.ALPN[0]) != "h2" || ch.SessionID[0] != 7 || ch.CipherSuites[0] != 0x1301 {
		t.Error("the parsed ClientHello changed with its input")
	}
}

func TestNoExtensionsBlock(t *testing.T) {
	ch := baseHello()
	ch.NoExtensions = true
	body := mustMarshal(t, ch)
	got, err := ParseClientHello(body)
	if err != nil || !got.NoExtensions || len(got.Extensions) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if again := mustMarshal(t, got); !bytes.Equal(again, body) {
		t.Error("no-extension ClientHello re-encodes differently")
	}

	// An empty block (length 0) is not the same as no block at all.
	ch.NoExtensions = false
	empty := mustMarshal(t, ch)
	if len(empty) != len(body)+2 {
		t.Fatalf("empty block adds %d bytes, want 2", len(empty)-len(body))
	}
	got, err = ParseClientHello(empty)
	if err != nil || got.NoExtensions {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestFramingFaults(t *testing.T) {
	good := mustMarshal(t, baseHello(ServerNameExtension("example.com")))

	t.Run("a byte after the extensions", func(t *testing.T) {
		_, err := ParseClientHello(append(append([]byte(nil), good...), 0))
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("session id of 33 bytes", func(t *testing.T) {
		ch := baseHello()
		ch.SessionID = make([]byte, 33)
		raw := mustMarshalUnchecked(ch)
		_, err := ParseClientHello(raw)
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("no cipher suites", func(t *testing.T) {
		raw := rawHello(func(w *builder) {
			w.u16(0x0303)
			w.raw(make([]byte, 32))
			w.vec8(func() {})
			w.vec16(func() {})
			w.vec8(func() { w.u8(0) })
		})
		_, err := ParseClientHello(raw)
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("cipher suite list of odd length", func(t *testing.T) {
		raw := rawHello(func(w *builder) {
			w.u16(0x0303)
			w.raw(make([]byte, 32))
			w.vec8(func() {})
			w.vec16(func() { w.raw([]byte{0x13, 0x01, 0x13}) })
			w.vec8(func() { w.u8(0) })
		})
		_, err := ParseClientHello(raw)
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("no compression methods", func(t *testing.T) {
		raw := rawHello(func(w *builder) {
			w.u16(0x0303)
			w.raw(make([]byte, 32))
			w.vec8(func() {})
			w.vec16(func() { w.u16(0x1301) })
			w.vec8(func() {})
		})
		_, err := ParseClientHello(raw)
		wantAlert(t, err, record.DecodeError)
	})
	t.Run("extension longer than the block", func(t *testing.T) {
		raw := rawHello(func(w *builder) {
			w.u16(0x0303)
			w.raw(make([]byte, 32))
			w.vec8(func() {})
			w.vec16(func() { w.u16(0x1301) })
			w.vec8(func() { w.u8(0) })
			w.vec16(func() {
				w.u16(ExtServerName)
				w.u16(50)
				w.raw([]byte{1, 2})
			})
		})
		_, err := ParseClientHello(raw)
		wantAlert(t, err, record.DecodeError)
	})
}

func rawHello(f func(w *builder)) []byte {
	w := &builder{}
	f(w)
	return w.b
}

// mustMarshalUnchecked encodes without the length checks Marshal makes, to
// build the invalid messages a hostile peer could send.
func mustMarshalUnchecked(ch *ClientHello) []byte {
	return rawHello(func(w *builder) {
		w.u16(ch.LegacyVersion)
		w.raw(ch.Random[:])
		w.vec8(func() { w.raw(ch.SessionID) })
		w.vec16(func() {
			for _, c := range ch.CipherSuites {
				w.u16(c)
			}
		})
		w.vec8(func() { w.raw(ch.CompressionMethods) })
		w.vec16(func() {
			for _, e := range ch.Extensions {
				w.u16(e.Type)
				w.vec16(func() { w.raw(e.Data) })
			}
		})
	})
}

func parseWith(t *testing.T, exts ...Extension) (*ClientHello, error) {
	t.Helper()
	return ParseClientHello(mustMarshalUnchecked(baseHello(exts...)))
}

func TestExtensionRules(t *testing.T) {
	psk := Extension{Type: ExtPreSharedKey, Data: rawHello(func(w *builder) {
		w.vec16(func() {
			w.vec16(func() { w.raw([]byte("ticket")) })
			w.u32(1234)
		})
		w.vec16(func() { w.vec8(func() { w.raw(make([]byte, 32)) }) })
	})}
	pskTwoIDs := Extension{Type: ExtPreSharedKey, Data: rawHello(func(w *builder) {
		w.vec16(func() {
			for range 2 {
				w.vec16(func() { w.raw([]byte("t")) })
				w.u32(1)
			}
		})
		w.vec16(func() { w.vec8(func() { w.raw(make([]byte, 32)) }) })
	})}
	shortBinder := Extension{Type: ExtPreSharedKey, Data: rawHello(func(w *builder) {
		w.vec16(func() {
			w.vec16(func() { w.raw([]byte("t")) })
			w.u32(1)
		})
		w.vec16(func() { w.vec8(func() { w.raw(make([]byte, 31)) }) })
	})}
	sni := func(f func(w *builder)) Extension { return Extension{Type: ExtServerName, Data: rawHello(f)} }

	cases := []struct {
		name string
		exts []Extension
		want record.AlertDescription // 0 means it must parse
		ext  string                  // expected in the message
	}{
		{"extension sent twice", []Extension{SupportedGroupsExtension(29), SupportedGroupsExtension(23)}, record.IllegalParameter, "supported_groups"},
		{"pre_shared_key last", []Extension{ServerNameExtension("a.example"), psk}, 0, ""},
		{"pre_shared_key not last", []Extension{psk, ServerNameExtension("a.example")}, record.IllegalParameter, "pre_shared_key"},
		{"identities and binders differ", []Extension{pskTwoIDs}, record.IllegalParameter, "pre_shared_key"},
		{"binder under 32 bytes", []Extension{shortBinder}, record.DecodeError, "pre_shared_key"},
		{"key share group twice", []Extension{KeyShareExtension(KeyShare{29, make([]byte, 32)}, KeyShare{29, make([]byte, 32)})}, record.IllegalParameter, "key_share"},
		{"empty key exchange", []Extension{KeyShareExtension(KeyShare{29, nil})}, record.DecodeError, "key_share"},
		{"empty key share list", []Extension{KeyShareExtension()}, 0, ""},
		{"no versions", []Extension{SupportedVersionsExtension()}, record.DecodeError, "supported_versions"},
		{"odd version list", []Extension{{Type: ExtSupportedVersions, Data: []byte{3, 3, 4, 3}}}, record.DecodeError, "supported_versions"},
		{"no groups", []Extension{SupportedGroupsExtension()}, record.DecodeError, "supported_groups"},
		{"no signature algorithms", []Extension{SignatureAlgorithmsExtension()}, record.DecodeError, "signature_algorithms"},
		{"empty protocol name", []Extension{{Type: ExtALPN, Data: []byte{0, 3, 2, 'h', '2', 0}}}, record.DecodeError, "application_layer_protocol_negotiation"},
		{"two host names", []Extension{sni(func(w *builder) {
			w.vec16(func() {
				for _, n := range []string{"a.example", "b.example"} {
					w.u8(0)
					w.vec16(func() { w.raw([]byte(n)) })
				}
			})
		})}, record.IllegalParameter, "server_name"},
		{"host name with a control byte", []Extension{ServerNameExtension("a\x1b[31m.example")}, record.IllegalParameter, "server_name"},
		{"host name with a space", []Extension{ServerNameExtension("a b")}, record.IllegalParameter, "server_name"},
		{"empty host name", []Extension{ServerNameExtension("")}, record.IllegalParameter, "server_name"},
		{"host name ending in a dot", []Extension{ServerNameExtension("example.com.")}, record.IllegalParameter, "server_name"},
		{"another name type is skipped", []Extension{sni(func(w *builder) {
			w.vec16(func() {
				w.u8(7)
				w.vec16(func() { w.raw([]byte("whatever")) })
			})
		})}, 0, ""},
		{"empty name list", []Extension{{Type: ExtServerName, Data: []byte{0, 0}}}, record.DecodeError, "server_name"},
		{"early_data with a body", []Extension{{Type: ExtEarlyData, Data: []byte{1}}}, record.DecodeError, "early_data"},
		{"early_data empty", []Extension{EmptyExtension(ExtEarlyData)}, 0, ""},
		{"record_size_limit of 3 bytes", []Extension{{Type: ExtRecordSizeLimit, Data: []byte{1, 2, 3}}}, record.DecodeError, "record_size_limit"},
		{"empty cookie", []Extension{{Type: ExtCookie, Data: []byte{0, 0}}}, record.DecodeError, "cookie"},
		{"no point formats", []Extension{{Type: ExtECPointFormats, Data: []byte{0}}}, record.DecodeError, "ec_point_formats"},
		{"unknown extensions are kept", []Extension{{Type: 0x1234, Data: []byte("x")}, {Type: 0x0a0a}}, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseWith(t, c.exts...)
			if c.want == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantAlert(t, err, c.want)
			if !strings.Contains(err.Error(), c.ext) {
				t.Errorf("%q does not name %s", err, c.ext)
			}
		})
	}
}

func TestDecodedViews(t *testing.T) {
	ch, err := parseWith(t,
		ServerNameExtension("example.com"),
		SupportedVersionsExtension(0x2a2a, VersionTLS13, VersionTLS12),
		SupportedGroupsExtension(0x4a4a, GroupX25519, GroupSecp256r1),
		SignatureAlgorithmsExtension(0x0403, 0x0804),
		SignatureAlgorithmsCertExtension(0x0401),
		ECPointFormatsExtension(0),
		PSKModesExtension(1),
		ALPNExtension("h2", "http/1.1"),
		KeyShareExtension(KeyShare{GroupX25519, bytes.Repeat([]byte{9}, 32)}),
		PaddingExtension(17),
		Extension{Type: ExtRecordSizeLimit, Data: []byte{0x40, 0x01}},
		Extension{Type: ExtCompressCertificate, Data: []byte{2, 0, 2}},
		Extension{Type: ExtCookie, Data: []byte{0, 2, 'c', 'k'}},
	)
	if err != nil {
		t.Fatal(err)
	}
	eq16 := func(got []uint16, want ...uint16) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}
	switch {
	case ch.ServerName != "example.com":
		t.Error("server name")
	case !eq16(ch.SupportedVersions, 0x2a2a, VersionTLS13, VersionTLS12):
		t.Error("versions")
	case !eq16(ch.SupportedGroups, 0x4a4a, GroupX25519, GroupSecp256r1):
		t.Error("groups")
	case !eq16(ch.SignatureAlgorithms, 0x0403, 0x0804) || !eq16(ch.SignatureAlgorithmsCert, 0x0401):
		t.Error("signature algorithms")
	case !bytes.Equal(ch.ECPointFormats, []byte{0}) || !bytes.Equal(ch.PSKModes, []byte{1}):
		t.Error("point formats or psk modes")
	case len(ch.ALPN) != 2 || string(ch.ALPN[1]) != "http/1.1":
		t.Error("ALPN")
	case len(ch.KeyShares) != 1 || ch.KeyShares[0].Group != GroupX25519 || len(ch.KeyShares[0].Data) != 32:
		t.Error("key share")
	case ch.PaddingLen != 17 || ch.RecordSizeLimit != 0x4001 || !eq16(ch.CompressCertificate, 2) || string(ch.Cookie) != "ck":
		t.Error("padding, record size limit, compression or cookie")
	}
	if !ch.Has(ExtPadding) || ch.Has(ExtEarlyData) {
		t.Error("Has")
	}
}

func TestMarshalRefusesWhatCannotBeEncoded(t *testing.T) {
	long := strings.Repeat("p", 256)
	cases := map[string]*ClientHello{
		"session id of 33 bytes": func() *ClientHello { c := baseHello(); c.SessionID = make([]byte, 33); return c }(),
		"no cipher suites":       func() *ClientHello { c := baseHello(); c.CipherSuites = nil; return c }(),
		"no compression":         func() *ClientHello { c := baseHello(); c.CompressionMethods = nil; return c }(),
		"extensions over 64 KiB": baseHello(PaddingExtension(70000)),
		"protocol name of 256":   baseHello(ALPNExtension(long)),
	}
	for name, ch := range cases {
		if _, err := ch.Marshal(); err == nil {
			t.Errorf("%s: Marshal succeeded", name)
		}
	}
}

func TestGREASEAndUnknownExtensionsKeepTheirPlace(t *testing.T) {
	ch := baseHello(
		Extension{Type: 0x0a0a},
		ServerNameExtension("example.com"),
		Extension{Type: 0x4242, Data: []byte{1, 2, 3}},
		Extension{Type: 0xfafa, Data: []byte{0}},
	)
	got, err := ParseClientHello(mustMarshal(t, ch))
	if err != nil {
		t.Fatal(err)
	}
	var order []uint16
	for _, e := range got.Extensions {
		order = append(order, e.Type)
	}
	if len(order) != 4 || order[0] != 0x0a0a || order[1] != 0 || order[2] != 0x4242 || order[3] != 0xfafa {
		t.Errorf("extension order %x", order)
	}
}
