package chacha20poly1305

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

const (
	// Overhead is the length of the tag.
	Overhead = 16

	// MaxPlaintext keeps the 32-bit block counter from repeating.
	maxPlaintext = (1<<32 - 2) * 64
)

var errOpen = errors.New("chacha20poly1305: message authentication failed")

type aead struct {
	key [8]uint32
}

// New returns the AEAD of RFC 8439 for a 32-byte key. It implements
// cipher.AEAD: the nonce is 12 bytes, the tag 16, and a nonce must never be
// used twice with one key.
func New(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: key must be 32 bytes")
	}
	return &aead{key: loadKey(key)}, nil
}

func (*aead) NonceSize() int { return NonceSize }
func (*aead) Overhead() int  { return Overhead }

// tag is the Poly1305 tag over the associated data and ciphertext, each padded
// to a multiple of 16 bytes, then their two lengths, under a key that is the
// first half of keystream block 0.
func (a *aead) tag(nonce *[3]uint32, aad, ciphertext []byte) [16]byte {
	var block0 [64]byte
	block(&block0, &a.key, 0, nonce)
	var polyKey [32]byte
	copy(polyKey[:], block0[:32])

	var p poly1305
	p.init(&polyKey)
	var zeros [16]byte
	p.Write(aad)
	p.Write(zeros[:(16-len(aad)%16)%16])
	p.Write(ciphertext)
	p.Write(zeros[:(16-len(ciphertext)%16)%16])
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ciphertext)))
	p.Write(lens[:])
	return p.Sum()
}

// Seal appends the encrypted plaintext and its tag to dst. It panics if the
// nonce is not 12 bytes or the plaintext is too long, as cipher.AEAD allows.
func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: wrong nonce length")
	}
	if uint64(len(plaintext)) > maxPlaintext {
		panic("chacha20poly1305: plaintext too long")
	}
	n := loadNonce(nonce)
	ret, out := sliceForAppend(dst, len(plaintext)+Overhead)
	xorKeyStream(out[:len(plaintext)], plaintext, &a.key, 1, &n)
	tag := a.tag(&n, additionalData, out[:len(plaintext)])
	copy(out[len(plaintext):], tag[:])
	return ret
}

// Open checks the tag and, only if it is right, appends the plaintext to dst.
func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("chacha20poly1305: wrong nonce length")
	}
	if len(ciphertext) < Overhead {
		return nil, errOpen
	}
	body, received := ciphertext[:len(ciphertext)-Overhead], ciphertext[len(ciphertext)-Overhead:]
	if uint64(len(body)) > maxPlaintext {
		return nil, errOpen
	}
	n := loadNonce(nonce)
	want := a.tag(&n, additionalData, body)
	if subtle.ConstantTimeCompare(want[:], received) != 1 {
		return nil, errOpen
	}
	ret, out := sliceForAppend(dst, len(body))
	xorKeyStream(out, body, &a.key, 1, &n)
	return ret, nil
}

// sliceForAppend extends in by n bytes and returns the longer slice and the
// new bytes, as the standard library's AEADs do.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	return head, head[len(in):]
}
