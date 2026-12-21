package handshake

import "testing"

func TestGREASEValues(t *testing.T) {
	want := map[uint16]bool{}
	for i := uint16(0); i < 16; i++ {
		want[i<<12|0x0a00|i<<4|0x0a] = true
	}
	for v := 0; v <= 0xffff; v++ {
		if got := IsGREASE(uint16(v)); got != want[uint16(v)] {
			t.Fatalf("IsGREASE(%#04x) = %v", v, got)
		}
	}
	if len(want) != 16 || !want[0x0a0a] || !want[0xfafa] || want[0x0a1a] {
		t.Fatal("the table of GREASE values is wrong")
	}
}

func TestNames(t *testing.T) {
	cases := []struct{ got, want string }{
		{CipherSuiteName(0x1301), "TLS_AES_128_GCM_SHA256 (0x1301)"},
		{CipherSuiteName(0xc02f), "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)"},
		{CipherSuiteName(0x00ff), "TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff)"},
		{CipherSuiteName(0xdada), "GREASE (0xdada)"},
		{CipherSuiteName(0x1234), "unknown (0x1234)"},
		{GroupName(GroupX25519), "x25519 (0x001d)"},
		{GroupName(0x11ec), "X25519MLKEM768 (0x11ec)"},
		{SignatureSchemeName(0x0807), "ed25519 (0x0807)"},
		{SignatureSchemeName(0x0804), "rsa_pss_rsae_sha256 (0x0804)"},
		{VersionName(VersionTLS13), "TLS 1.3 (0x0304)"},
		{VersionName(0x7a7a), "GREASE (0x7a7a)"},
		{ExtensionName(ExtKeyShare), "key_share (0x0033)"},
		{ExtensionName(0), "server_name (0x0000)"},
		{ExtensionName(0xff01), "renegotiation_info (0xff01)"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}

// The numbers used in names.go are the registry's. These are the ones a typo
// would hide: a few that the captured traffic also confirms.
func TestExtensionNumbers(t *testing.T) {
	for v, want := range map[uint16]uint16{
		ExtServerName: 0, ExtStatusRequest: 5, ExtSupportedGroups: 10, ExtECPointFormats: 11,
		ExtSignatureAlgorithms: 13, ExtALPN: 16, ExtSignedCertTimestamp: 18, ExtPadding: 21,
		ExtEncryptThenMAC: 22, ExtExtendedMasterSecret: 23, ExtCompressCertificate: 27, ExtSessionTicket: 35,
		ExtPreSharedKey: 41, ExtEarlyData: 42, ExtSupportedVersions: 43, ExtCookie: 44,
		ExtPSKKeyExchangeModes: 45, ExtSignatureAlgorithmsCert: 50, ExtKeyShare: 51, ExtRenegotiationInfo: 0xff01,
		ExtEncryptedClientHello: 0xfe0d,
	} {
		if v != want {
			t.Errorf("extension number %d, want %d", v, want)
		}
	}
}
