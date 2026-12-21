package aead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"github.com/Vasant18/Envelope/keysched"
)

func TestNewRefusesAKeyOfTheWrongLengthForTheSuite(t *testing.T) {
	// AES would accept 16, 24 or 32 bytes for any of its suites, so the
	// suite's own key length has to be checked: a 32-byte key under
	// TLS_AES_128_GCM_SHA256 is a bug somewhere above, not AES-256.
	for _, c := range []struct {
		suite keysched.Suite
		bad   []int
	}{
		{keysched.AES128GCMSHA256, []int{0, 15, 24, 32}},
		{keysched.AES256GCMSHA384, []int{0, 16, 24, 31}},
		{keysched.CHACHA20POLY1305SHA256, []int{0, 16, 31, 33}},
	} {
		for _, n := range c.bad {
			if _, err := New(c.suite.ID, make([]byte, n)); err == nil {
				t.Errorf("%s: a key of %d bytes was accepted", c.suite.Name, n)
			}
		}
		if _, err := New(c.suite.ID, make([]byte, c.suite.KeyLen)); err != nil {
			t.Errorf("%s: %v", c.suite.Name, err)
		}
	}
	for _, id := range []uint16{0, 0x1304, 0x1305, 0xc02f} {
		if _, err := New(id, make([]byte, 16)); err == nil {
			t.Errorf("suite %#04x was accepted", id)
		}
	}
}

func TestEachSuiteGetsItsOwnCipher(t *testing.T) {
	key16, key32 := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32)
	nonce := make([]byte, 12)
	plain := []byte("same input, different ciphers")

	sealed := map[string][]byte{}
	for _, c := range []struct {
		name string
		id   uint16
		key  []byte
	}{{"aes128", keysched.AES128GCMSHA256.ID, key16}, {"aes256", keysched.AES256GCMSHA384.ID, key32}, {"chacha", keysched.CHACHA20POLY1305SHA256.ID, key32}} {
		a, err := New(c.id, c.key)
		if err != nil {
			t.Fatal(err)
		}
		if a.NonceSize() != 12 || a.Overhead() != 16 {
			t.Errorf("%s: nonce %d overhead %d", c.name, a.NonceSize(), a.Overhead())
		}
		sealed[c.name] = a.Seal(nil, nonce, plain, nil)
		if got, err := a.Open(nil, nonce, sealed[c.name], nil); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%s: round trip: %v", c.name, err)
		}
	}
	// AES-GCM is the standard library's, byte for byte.
	for name, key := range map[string][]byte{"aes128": key16, "aes256": key32} {
		block, _ := aes.NewCipher(key)
		g, _ := cipher.NewGCM(block)
		if want := g.Seal(nil, nonce, plain, nil); !bytes.Equal(sealed[name], want) {
			t.Errorf("%s differs from crypto/cipher", name)
		}
	}
	if bytes.Equal(sealed["aes256"], sealed["chacha"]) || bytes.Equal(sealed["aes128"], sealed["aes256"]) {
		t.Error("two suites produced the same bytes")
	}
}

func TestRecordLimits(t *testing.T) {
	if got := RecordLimit(keysched.AES128GCMSHA256.ID); got != 23726566 {
		t.Errorf("AES-128-GCM: %d", got)
	}
	if got := RecordLimit(keysched.AES256GCMSHA384.ID); got != 23726566 {
		t.Errorf("AES-256-GCM: %d", got)
	}
	if got := RecordLimit(keysched.CHACHA20POLY1305SHA256.ID); got != ^uint64(0) {
		t.Errorf("ChaCha20-Poly1305: %d", got)
	}
}
