package handshake

import (
	"math/rand"
	"path/filepath"
	"testing"
)

// chromeHello is a ClientHello shaped like Chrome's: GREASE in every list,
// extensions in a shuffled order, ALPN h2 and http/1.1. The values are the
// ones behind the published JA4 fingerprint of Chrome 120 and later,
// t13d1516h2_8daaf6152771_02713d6af862, so the fingerprint below is a check
// against someone else's number, not against this code.
func chromeHello(t *testing.T, extOrder []uint16, applicationSettings uint16) *ClientHello {
	ch := baseHello()
	ch.LegacyVersion = VersionTLS12
	ch.CipherSuites = []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	byType := map[uint16]Extension{
		ExtServerName:           ServerNameExtension("example.com"),
		ExtStatusRequest:        {Type: ExtStatusRequest, Data: []byte{1, 0, 0, 0, 0}},
		ExtSupportedGroups:      SupportedGroupsExtension(0x2a2a, 0x11ec, 29, 23, 24),
		ExtECPointFormats:       ECPointFormatsExtension(0),
		ExtSignatureAlgorithms:  SignatureAlgorithmsExtension(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601),
		ExtALPN:                 ALPNExtension("h2", "http/1.1"),
		ExtSignedCertTimestamp:  EmptyExtension(ExtSignedCertTimestamp),
		ExtExtendedMasterSecret: EmptyExtension(ExtExtendedMasterSecret),
		ExtCompressCertificate:  {Type: ExtCompressCertificate, Data: []byte{2, 0, 2}},
		ExtSessionTicket:        EmptyExtension(ExtSessionTicket),
		ExtSupportedVersions:    SupportedVersionsExtension(0x3a3a, VersionTLS13, VersionTLS12),
		ExtPSKKeyExchangeModes:  PSKModesExtension(1),
		ExtKeyShare:             KeyShareExtension(KeyShare{0x2a2a, []byte{0}}, KeyShare{GroupX25519, make([]byte, 32)}),
		applicationSettings:     {Type: applicationSettings, Data: []byte{0, 3, 2, 'h', '2'}},
		ExtEncryptedClientHello: {Type: ExtEncryptedClientHello, Data: []byte{0}},
		ExtRenegotiationInfo:    {Type: ExtRenegotiationInfo, Data: []byte{0}},
		0x0a0a:                  EmptyExtension(0x0a0a),
		0xfafa:                  {Type: 0xfafa, Data: []byte{0}},
	}
	for _, typ := range extOrder {
		ch.Extensions = append(ch.Extensions, byType[typ])
	}
	return parsed(t, ch)
}

// parsed sends a ClientHello through the wire format, which fills in the
// decoded views the fingerprints read.
func parsed(t *testing.T, ch *ClientHello) *ClientHello {
	t.Helper()
	out, err := ParseClientHello(mustMarshalUnchecked(ch))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var chromeExtensions = []uint16{
	0x0a0a, ExtServerName, ExtStatusRequest, ExtSupportedGroups, ExtECPointFormats, ExtSignatureAlgorithms,
	ExtALPN, ExtSignedCertTimestamp, ExtExtendedMasterSecret, ExtCompressCertificate, ExtSessionTicket,
	ExtSupportedVersions, ExtPSKKeyExchangeModes, ExtKeyShare, ExtApplicationSettingsOld,
	ExtEncryptedClientHello, ExtRenegotiationInfo, 0xfafa,
}

func TestJA4MatchesChromesPublishedFingerprints(t *testing.T) {
	got := chromeHello(t, chromeExtensions, ExtApplicationSettingsOld).JA4('t').String()
	if want := "t13d1516h2_8daaf6152771_02713d6af862"; got != want {
		t.Errorf("Chrome with the old ALPS codepoint: %s, want %s", got, want)
	}
	// The same browser with the newer application_settings codepoint changes
	// only the extension hash, as published: t13d1516h2_8daaf6152771_d8a2da3f94cd.
	chromeNew := make([]uint16, len(chromeExtensions))
	copy(chromeNew, chromeExtensions)
	for i, e := range chromeNew {
		if e == ExtApplicationSettingsOld {
			chromeNew[i] = ExtApplicationSettings
		}
	}
	got = chromeHello(t, chromeNew, ExtApplicationSettings).JA4('t').String()
	if want := "t13d1516h2_8daaf6152771_d8a2da3f94cd"; got != want {
		t.Errorf("Chrome with the new ALPS codepoint: %s, want %s", got, want)
	}
}

// Chrome shuffles its extensions on every connection. JA4 sorts them, so it
// stays put; JA3 lists them in the order sent, so it does not.
func TestShuffledExtensionsKeepJA4ButNotJA3(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	base := chromeHello(t, chromeExtensions, ExtApplicationSettingsOld)
	want := base.JA4('t').String()
	_, ja3 := base.JA3()

	differing := 0
	for i := 0; i < 50; i++ {
		order := append([]uint16(nil), chromeExtensions...)
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] })
		ch := chromeHello(t, order, ExtApplicationSettingsOld)
		if got := ch.JA4('t').String(); got != want {
			t.Fatalf("shuffle %d changed JA4: %s, want %s", i, got, want)
		}
		if _, h := ch.JA3(); h != ja3 {
			differing++
		}
	}
	if differing < 45 {
		t.Errorf("JA3 changed in only %d of 50 shuffles", differing)
	}
}

func TestJA3MatchesThePublishedExample(t *testing.T) {
	// The example in the JA3 project's own description.
	ch := baseHello(
		ServerNameExtension("example.com"),
		SupportedGroupsExtension(23, 24, 25),
		ECPointFormatsExtension(0),
	)
	ch.LegacyVersion = 769
	ch.CipherSuites = []uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4}
	ch = parsed(t, ch)
	text, hash := ch.JA3()
	if want := "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"; text != want {
		t.Errorf("JA3 text %q, want %q", text, want)
	}
	if want := "ada70206e40642a3e4461f35503241d5"; hash != want {
		t.Errorf("JA3 %s, want %s", hash, want)
	}
}

func TestJA3IgnoresGREASE(t *testing.T) {
	ch := baseHello(Extension{Type: 0x0a0a}, SupportedGroupsExtension(0x1a1a, 29), ECPointFormatsExtension(0))
	ch.CipherSuites = []uint16{0x2a2a, 0x1301}
	ch = parsed(t, ch)
	text, _ := ch.JA3()
	if want := "771,4865,10-11,29,0"; text != want {
		t.Errorf("%q, want %q", text, want)
	}
}

func TestJA4ALPNRules(t *testing.T) {
	cases := []struct {
		alpn []byte
		want string
	}{
		{nil, "00"},
		{[]byte("h2"), "h2"},
		{[]byte("http/1.1"), "h1"},
		{[]byte("a"), "aa"},
		{[]byte{0xab, 0xcd}, "ad"},       // not alphanumeric: first and last hex digits
		{[]byte{0x20, 0x61}, "21"},       // first byte is a space
		{[]byte{0x30, 0xab}, "3b"},       // last byte is not alphanumeric
		{[]byte{0x0a, 0xbb, 0xff}, "0f"}, // hex 0abbff
		{[]byte("h2c"), "hc"},
	}
	for _, c := range cases {
		if got := ja4ALPN(c.alpn); got != c.want {
			t.Errorf("ALPN %q: %q, want %q", c.alpn, got, c.want)
		}
	}
}

func TestJA4Fields(t *testing.T) {
	t.Run("version comes from supported_versions, ignoring GREASE", func(t *testing.T) {
		ch := parsed(t, baseHello(SupportedVersionsExtension(0x0a0a, VersionTLS12, VersionTLS13, VersionTLS10)))
		if a := ch.JA4('t').A; a[1:3] != "13" {
			t.Errorf("%s", a)
		}
	})
	t.Run("version falls back to the legacy field", func(t *testing.T) {
		ch := baseHello()
		for legacy, want := range map[uint16]string{0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2", 0xfefd: "d2", 0x1234: "00"} {
			ch.LegacyVersion = legacy
			if a := ch.JA4('t').A; a[1:3] != want {
				t.Errorf("legacy %#x: %s, want %s", legacy, a, want)
			}
		}
		// Only GREASE in supported_versions: the legacy field decides.
		ch = parsed(t, baseHello(SupportedVersionsExtension(0x0a0a, 0x1a1a)))
		if a := ch.JA4('t').A; a[1:3] != "12" {
			t.Errorf("%s", a)
		}
	})
	t.Run("SNI flag and transport", func(t *testing.T) {
		with := parsed(t, baseHello(ServerNameExtension("example.com")))
		without := parsed(t, baseHello(EmptyExtension(ExtSessionTicket)))
		if with.JA4('t').A[0] != 't' || with.JA4('q').A[0] != 'q' {
			t.Error("transport")
		}
		if with.JA4('t').A[3] != 'd' || without.JA4('t').A[3] != 'i' {
			t.Error("sni flag")
		}
	})
	t.Run("counts skip GREASE and are capped at 99", func(t *testing.T) {
		ch := baseHello(Extension{Type: 0x0a0a}, ServerNameExtension("x.example"), EmptyExtension(ExtSessionTicket))
		ch.CipherSuites = []uint16{0x0a0a, 0x1301, 0x1302, 0xdada}
		if a := ch.JA4('t').A; a[4:6] != "02" || a[6:8] != "02" {
			t.Errorf("counts in %s", a)
		}
		ch.CipherSuites = nil
		for i := 0; i < 150; i++ {
			ch.CipherSuites = append(ch.CipherSuites, uint16(0x1000+i))
		}
		if a := ch.JA4('t').A; a[4:6] != "99" {
			t.Errorf("cipher count %s", a[4:6])
		}
	})
	t.Run("SCSV values count, GREASE does not", func(t *testing.T) {
		ch := baseHello()
		ch.CipherSuites = []uint16{0x00ff, 0x5600, 0x0a0a}
		if a := ch.JA4('t').A; a[4:6] != "02" {
			t.Errorf("%s", a)
		}
	})
	t.Run("no extensions: all zero", func(t *testing.T) {
		ch := baseHello()
		ch.NoExtensions = true
		j := ch.JA4('t')
		if j.C != "000000000000" || j.A[6:8] != "00" {
			t.Errorf("%s", j)
		}
	})
	t.Run("only SNI and ALPN: the extension hash is zero", func(t *testing.T) {
		ch := baseHello(ServerNameExtension("x.example"), ALPNExtension("h2"))
		if c := ch.JA4('t').C; c != "000000000000" {
			t.Errorf("%s", c)
		}
	})
	t.Run("no signature algorithms: no underscore in the hashed text", func(t *testing.T) {
		with := parsed(t, baseHello(EmptyExtension(ExtSessionTicket), SignatureAlgorithmsExtension(0x0403)))
		without := parsed(t, baseHello(EmptyExtension(ExtSessionTicket)))
		if with.JA4('t').C == without.JA4('t').C {
			t.Error("signature algorithms do not reach the hash")
		}
		if got, want := without.JA4('t').C, hash12("0023"); got != want {
			t.Errorf("%s, want %s", got, want)
		}
		if got, want := with.JA4('t').C, hash12("000d,0023_0403"); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	})
	t.Run("the order of signature algorithms matters, of ciphers does not", func(t *testing.T) {
		a := parsed(t, baseHello(SignatureAlgorithmsExtension(0x0403, 0x0804)))
		b := parsed(t, baseHello(SignatureAlgorithmsExtension(0x0804, 0x0403)))
		if a.JA4('t').C == b.JA4('t').C {
			t.Error("signature algorithm order ignored")
		}
		a.CipherSuites = []uint16{0x1301, 0x1302}
		b.CipherSuites = []uint16{0x1302, 0x1301}
		if a.JA4('t').B != b.JA4('t').B {
			t.Error("cipher order changed the hash")
		}
	})
}

// Fingerprints of the captured clients, to notice if the code changes them.
// They are this code's own output, not an outside reference.
func TestCapturedFingerprintsDoNotDrift(t *testing.T) {
	dir := filepath.Join("..", "testdata", "clienthello")
	want := map[string]string{
		"curl-8.14-secure-transport-http1.bin": "t13d4907h1_0d8feac7bc37_7395dae3b2f3",
		"curl-8.14-secure-transport-http2.bin": "t13d4907h2_0d8feac7bc37_7395dae3b2f3",
		"go-1.27.bin":                          "t13d1312h2_f57a46bbacb6_f50d94e863eb",
		"python-3.14-openssl-3.6.bin":          "t13d1712h2_ab0a1bf427ad_8e6e362c5eac",
		"openssl-4.1-tls12.bin":                "t12d270800_a2460661a67a_36cef8aed422",
		"openssl-4.1-default.bin":              "t13d301100_1d37bd780c83_e44827223d20",
		"openssl-4.1-alpn-x25519-p256.bin":     "t13d3012h2_1d37bd780c83_e44827223d20",
	}
	for name, ja4 := range want {
		if got := capturedHello(t, filepath.Join(dir, name)).JA4('t').String(); got != ja4 {
			t.Errorf("%s: %s, want %s", name, got, ja4)
		}
	}
	// The two curl runs differ only in ALPN, so only part A changes.
	a := capturedHello(t, filepath.Join(dir, "curl-8.14-secure-transport-http1.bin")).JA4('t')
	b := capturedHello(t, filepath.Join(dir, "curl-8.14-secure-transport-http2.bin")).JA4('t')
	if a.B != b.B || a.C != b.C || a.A == b.A {
		t.Errorf("curl http/1.1 %s and h2 %s", a, b)
	}
}
