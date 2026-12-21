// Package chacha20poly1305 is ChaCha20-Poly1305 (RFC 8439), written out from
// the RFC. The Go standard library has no public implementation of it, and
// TLS 1.3 requires the suite, so this one is here. It has no secret-dependent
// branches or table lookups, and is checked against the RFC's vectors,
// OpenSSL's output and a second, big-integer implementation of Poly1305; it
// has not been audited, and is not for use outside this project.
package chacha20poly1305

import (
	"encoding/binary"
	"math/bits"
)

const (
	KeySize   = 32
	NonceSize = 12
)

// The first four words of the state spell "expand 32-byte k".
const (
	sigma0 = 0x61707865
	sigma1 = 0x3320646e
	sigma2 = 0x79622d32
	sigma3 = 0x6b206574
)

func quarterRound(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 16)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 12)
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 8)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 7)
	return a, b, c, d
}

// block computes one 64-byte keystream block: twenty rounds over the state
// built from the key, the block counter and the nonce, added to the state
// it started from.
func block(out *[64]byte, key *[8]uint32, counter uint32, nonce *[3]uint32) {
	in := [16]uint32{
		sigma0, sigma1, sigma2, sigma3,
		key[0], key[1], key[2], key[3],
		key[4], key[5], key[6], key[7],
		counter, nonce[0], nonce[1], nonce[2],
	}
	x := in
	for i := 0; i < 10; i++ {
		// Column rounds.
		x[0], x[4], x[8], x[12] = quarterRound(x[0], x[4], x[8], x[12])
		x[1], x[5], x[9], x[13] = quarterRound(x[1], x[5], x[9], x[13])
		x[2], x[6], x[10], x[14] = quarterRound(x[2], x[6], x[10], x[14])
		x[3], x[7], x[11], x[15] = quarterRound(x[3], x[7], x[11], x[15])
		// Diagonal rounds.
		x[0], x[5], x[10], x[15] = quarterRound(x[0], x[5], x[10], x[15])
		x[1], x[6], x[11], x[12] = quarterRound(x[1], x[6], x[11], x[12])
		x[2], x[7], x[8], x[13] = quarterRound(x[2], x[7], x[8], x[13])
		x[3], x[4], x[9], x[14] = quarterRound(x[3], x[4], x[9], x[14])
	}
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i]+in[i])
	}
}

func loadKey(key []byte) (k [8]uint32) {
	for i := range k {
		k[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	return k
}

func loadNonce(nonce []byte) (n [3]uint32) {
	for i := range n {
		n[i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	return n
}

// xorKeyStream encrypts or decrypts src into dst (they may be the same
// slice) with the keystream that starts at the given block counter. The
// counter is 32 bits, so a message of 2^32 blocks or more would repeat it.
func xorKeyStream(dst, src []byte, key *[8]uint32, counter uint32, nonce *[3]uint32) {
	var ks [64]byte
	for len(src) > 0 {
		block(&ks, key, counter, nonce)
		n := min(len(src), 64)
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ ks[i]
		}
		dst, src = dst[n:], src[n:]
		counter++
	}
}
