package handshake

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// JA4 is the three parts of a JA4 fingerprint (FoxIO's TLS client
// fingerprint). A and the two hashes are stable when a client shuffles its
// extensions, which is why it replaced JA3.
type JA4 struct{ A, B, C string }

func (j JA4) String() string { return j.A + "_" + j.B + "_" + j.C }

// JA4 computes the fingerprint. transport is 't' for TCP, 'q' for QUIC.
func (ch *ClientHello) JA4(transport byte) JA4 {
	// The highest non-GREASE entry of supported_versions, else the legacy field.
	version := ch.LegacyVersion
	if hv, ok := ch.highestVersion(); ok {
		version = hv
	}

	sni := byte('i')
	if ch.Has(ExtServerName) {
		sni = 'd'
	}

	var suites []string
	for _, c := range ch.CipherSuites {
		if !IsGREASE(c) {
			suites = append(suites, fmt.Sprintf("%04x", c))
		}
	}
	extCount := 0
	var extsHashed []string
	for _, e := range ch.Extensions {
		if IsGREASE(e.Type) {
			continue
		}
		extCount++
		if e.Type != ExtServerName && e.Type != ExtALPN {
			extsHashed = append(extsHashed, fmt.Sprintf("%04x", e.Type))
		}
	}

	var alpn []byte
	if len(ch.ALPN) > 0 {
		alpn = ch.ALPN[0]
	}

	a := fmt.Sprintf("%c%s%c%02d%02d%s", transport, ja4Version(version), sni,
		min(len(suites), 99), min(extCount, 99), ja4ALPN(alpn))

	sort.Strings(suites)
	sort.Strings(extsHashed)
	var sigs []string
	for _, s := range ch.SignatureAlgorithms {
		if !IsGREASE(s) {
			sigs = append(sigs, fmt.Sprintf("%04x", s))
		}
	}
	c := "000000000000"
	if len(extsHashed) > 0 {
		in := strings.Join(extsHashed, ",")
		if len(sigs) > 0 {
			in += "_" + strings.Join(sigs, ",")
		}
		c = hash12(in)
	}
	b := "000000000000"
	if len(suites) > 0 {
		b = hash12(strings.Join(suites, ","))
	}
	return JA4{A: a, B: b, C: c}
}

func (ch *ClientHello) highestVersion() (uint16, bool) {
	var best uint16
	found := false
	for _, v := range ch.SupportedVersions {
		if !IsGREASE(v) && (!found || v > best) {
			best, found = v, true
		}
	}
	return best, found
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func ja4Version(v uint16) string {
	switch v {
	case VersionTLS13:
		return "13"
	case VersionTLS12:
		return "12"
	case VersionTLS11:
		return "11"
	case VersionTLS10:
		return "10"
	case VersionSSL30:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// ja4ALPN is the first and last character of the first ALPN value, or of its
// hex form if either end is not alphanumeric, or "00" with no ALPN.
func ja4ALPN(p []byte) string {
	if len(p) == 0 {
		return "00"
	}
	first, last := p[0], p[len(p)-1]
	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}
	h := hex.EncodeToString(p)
	return string([]byte{h[0], h[len(h)-1]})
}

// JA3 returns the older JA3 string and its MD5 (Salesforce's fingerprint):
// version, suites, extensions, groups and point formats, each in the order
// sent. A client that shuffles its extensions changes it on every connection.
func (ch *ClientHello) JA3() (text, hash string) {
	join16 := func(vals []uint16) string {
		var parts []string
		for _, v := range vals {
			if !IsGREASE(v) {
				parts = append(parts, strconv.Itoa(int(v)))
			}
		}
		return strings.Join(parts, "-")
	}
	var exts []uint16
	for _, e := range ch.Extensions {
		exts = append(exts, e.Type)
	}
	var formats []string
	for _, f := range ch.ECPointFormats {
		formats = append(formats, strconv.Itoa(int(f)))
	}
	text = fmt.Sprintf("%d,%s,%s,%s,%s", ch.LegacyVersion, join16(ch.CipherSuites), join16(exts),
		join16(ch.SupportedGroups), strings.Join(formats, "-"))
	sum := md5.Sum([]byte(text))
	return text, hex.EncodeToString(sum[:])
}
