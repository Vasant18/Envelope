package keysched

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"hash"
	"os"
	"path/filepath"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// The seven test cases of RFC 5869, appendix A (testdata/rfc5869).
func TestRFC5869Vectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "rfc5869", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string
		Hash   string
		IKM    string  `json:"ikm"`
		Salt   *string `json:"salt"`
		Info   string  `json:"info"`
		Length int
		PRK    string `json:"prk"`
		OKM    string `json:"okm"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 7 {
		t.Fatalf("%d cases, want 7", len(cases))
	}
	hashes := map[string]func() hash.Hash{"SHA-256": sha256.New, "SHA-1": sha1.New}
	for _, c := range cases {
		h := hashes[c.Hash]
		if h == nil {
			t.Fatalf("%s: unknown hash %s", c.Name, c.Hash)
		}
		var salt []byte
		if c.Salt != nil {
			salt = unhex(t, *c.Salt)
		}
		prk := Extract(h, salt, unhex(t, c.IKM))
		if hex.EncodeToString(prk) != c.PRK {
			t.Errorf("%s: PRK %x, want %s", c.Name, prk, c.PRK)
		}
		okm, err := Expand(h, unhex(t, c.PRK), unhex(t, c.Info), c.Length)
		if err != nil || hex.EncodeToString(okm) != c.OKM {
			t.Errorf("%s: OKM %x, want %s (%v)", c.Name, okm, c.OKM, err)
		}
	}
}

// The standard library's HKDF on inputs the RFC does not list.
func TestAgainstTheStandardLibrary(t *testing.T) {
	for _, h := range []func() hash.Hash{sha256.New, sha512.New384} {
		size := h().Size()
		lengths := []int{0, 1, size - 1, size, size + 1, 2*size + 7, 255 * size}
		for i := 0; i < 40; i++ {
			ikm := make([]byte, i*3)
			salt := make([]byte, i%5*size/2)
			info := make([]byte, i*2)
			rand.Read(ikm)
			rand.Read(salt)
			rand.Read(info)

			want, err := hkdf.Extract(h, ikm, salt)
			if err != nil {
				t.Fatal(err)
			}
			got := Extract(h, salt, ikm)
			if !bytes.Equal(got, want) {
				t.Fatalf("Extract differs for hash of %d bytes", size)
			}
			for _, n := range lengths {
				wantOKM, err := hkdf.Expand(h, want, string(info), n)
				if err != nil {
					t.Fatal(err)
				}
				gotOKM, err := Expand(h, got, info, n)
				if err != nil || !bytes.Equal(gotOKM, wantOKM) {
					t.Fatalf("Expand to %d bytes differs (%v)", n, err)
				}
			}
		}
	}
}

func TestExpandLimits(t *testing.T) {
	prk := make([]byte, 32)
	if out, err := Expand(sha256.New, prk, nil, 255*32); err != nil || len(out) != 255*32 {
		t.Errorf("the longest output: %d bytes, %v", len(out), err)
	}
	if _, err := Expand(sha256.New, prk, nil, 255*32+1); err == nil {
		t.Error("an output one byte too long was accepted")
	}
	if _, err := Expand(sha256.New, prk, nil, -1); err == nil {
		t.Error("a negative length was accepted")
	}
	if _, err := Expand(sha256.New, prk[:31], nil, 16); err == nil {
		t.Error("a key shorter than the hash was accepted")
	}
	if out, err := Expand(sha256.New, prk, nil, 0); err != nil || len(out) != 0 {
		t.Errorf("empty output: %d bytes, %v", len(out), err)
	}
	// A different counter or info gives a different block.
	a, _ := Expand(sha256.New, prk, []byte("a"), 64)
	b, _ := Expand(sha256.New, prk, []byte("b"), 64)
	if bytes.Equal(a, b) || bytes.Equal(a[:32], a[32:]) {
		t.Error("expansions repeat")
	}
}

func TestLabelEncoding(t *testing.T) {
	// "derived" over the hash of nothing, as in RFC 8448:
	// 00 20 | 0d "tls13 derived" | 20 e3b0c442...
	info, err := hkdfLabel(32, "derived", EmptyHash(AES128GCMSHA256))
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, "00200d746c7331332064657269766564"+"20"+"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	if !bytes.Equal(info, want) {
		t.Errorf("% x\nwant % x", info, want)
	}
	// "key" with no context: 00 10 | 09 "tls13 key" | 00
	info, _ = hkdfLabel(16, "key", nil)
	if !bytes.Equal(info, unhex(t, "0010"+"09746c733133206b6579"+"00")) {
		t.Errorf("key label % x", info)
	}

	cases := map[string]func() error{
		"empty label":    func() error { _, err := hkdfLabel(32, "", nil); return err },
		"label too long": func() error { _, err := hkdfLabel(32, string(make([]byte, 250)), nil); return err },
		"context of 256": func() error { _, err := hkdfLabel(32, "x", make([]byte, 256)); return err },
		"length 65536":   func() error { _, err := hkdfLabel(65536, "x", nil); return err },
		"negative":       func() error { _, err := hkdfLabel(-1, "x", nil); return err },
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The longest label and context that fit.
	if _, err := hkdfLabel(65535, string(make([]byte, 249)), make([]byte, 255)); err != nil {
		t.Errorf("the longest legal label: %v", err)
	}
}

func TestDifferentLabelsGiveDifferentSecrets(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	a, _ := ExpandLabel(sha256.New, secret, "c hs traffic", nil, 32)
	b, _ := ExpandLabel(sha256.New, secret, "s hs traffic", nil, 32)
	c, _ := ExpandLabel(sha256.New, secret, "c hs traffic", []byte{1}, 32)
	d, _ := ExpandLabel(sha256.New, secret, "c hs traffic", nil, 16)
	if bytes.Equal(a, b) || bytes.Equal(a, c) || bytes.Equal(a[:16], d) {
		t.Error("label, context or length did not change the output")
	}
}
