package lab

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
)

// KeyFromSecret turns a DH secret into a 16-byte AES key. TLS uses HKDF
// with labels and the transcript instead (see the key schedule); one hash is
// enough here.
func KeyFromSecret(secret []byte) []byte {
	h := sha256.New()
	h.Write([]byte("envelope lab key"))
	h.Write(secret)
	return h.Sum(nil)[:16]
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext and appends a 16-byte tag that covers both the
// ciphertext and aad. The nonce must never repeat under one key.
func Seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("lab: nonce must be 12 bytes")
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// Open checks the tag and decrypts. Any changed bit, in the ciphertext, the
// tag or aad, fails with the same error and returns no plaintext.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("lab: nonce must be 12 bytes")
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

// XOR returns a XOR b over the shorter length.
func XOR(a, b []byte) []byte {
	n := min(len(a), len(b))
	out := make([]byte, n)
	for i := range n {
		out[i] = a[i] ^ b[i]
	}
	return out
}
