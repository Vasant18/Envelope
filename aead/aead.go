// Package aead builds the record-protection cipher of a TLS 1.3 cipher suite
// from a traffic key. AES-GCM comes from the standard library; the standard
// library has no ChaCha20-Poly1305, so that one is the package of the same
// name in this module.
package aead

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"math"

	"github.com/Vasant18/Envelope/chacha20poly1305"
	"github.com/Vasant18/Envelope/keysched"
)

// New returns the AEAD of a cipher suite for a traffic key.
func New(suiteID uint16, key []byte) (cipher.AEAD, error) {
	suite, ok := keysched.SuiteByID(suiteID)
	if !ok {
		return nil, fmt.Errorf("aead: no cipher for suite %#04x", suiteID)
	}
	if len(key) != suite.KeyLen {
		return nil, fmt.Errorf("aead: %s needs a %d-byte key, got %d", suite.Name, suite.KeyLen, len(key))
	}
	switch suiteID {
	case keysched.AES128GCMSHA256.ID, keysched.AES256GCMSHA384.ID:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case keysched.CHACHA20POLY1305SHA256.ID:
		return chacha20poly1305.New(key)
	}
	return nil, fmt.Errorf("aead: no cipher for suite %#04x", suiteID)
}

// RecordLimit is how many records may be protected under one key before it
// must be replaced by a KeyUpdate (RFC 8446, section 5.5): about 2^24.5 for
// AES-GCM, to keep the chance of an attacker forging a record negligible.
// ChaCha20-Poly1305 has no limit before the 64-bit sequence number would wrap.
func RecordLimit(suiteID uint16) uint64 {
	switch suiteID {
	case keysched.AES128GCMSHA256.ID, keysched.AES256GCMSHA384.ID:
		return uint64(math.Pow(2, 24.5))
	}
	return math.MaxUint64
}
