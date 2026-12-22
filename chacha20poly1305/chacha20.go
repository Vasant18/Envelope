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

// core runs twenty rounds over the state built from the key, the block counter
// and the nonce, and adds the state it started from: the keystream block as 16
// words. The state lives in local variables, so it stays in registers instead of
// being read from and written back to an array on every quarter round.
func core(out *[16]uint32, key *[8]uint32, counter uint32, nonce *[3]uint32) {
	x0, x1, x2, x3 := uint32(sigma0), uint32(sigma1), uint32(sigma2), uint32(sigma3)
	x4, x5, x6, x7 := key[0], key[1], key[2], key[3]
	x8, x9, x10, x11 := key[4], key[5], key[6], key[7]
	x12, x13, x14, x15 := counter, nonce[0], nonce[1], nonce[2]
	for i := 0; i < 10; i++ {
		// Column rounds.
		x0, x4, x8, x12 = quarterRound(x0, x4, x8, x12)
		x1, x5, x9, x13 = quarterRound(x1, x5, x9, x13)
		x2, x6, x10, x14 = quarterRound(x2, x6, x10, x14)
		x3, x7, x11, x15 = quarterRound(x3, x7, x11, x15)
		// Diagonal rounds.
		x0, x5, x10, x15 = quarterRound(x0, x5, x10, x15)
		x1, x6, x11, x12 = quarterRound(x1, x6, x11, x12)
		x2, x7, x8, x13 = quarterRound(x2, x7, x8, x13)
		x3, x4, x9, x14 = quarterRound(x3, x4, x9, x14)
	}
	out[0], out[1], out[2], out[3] = x0+sigma0, x1+sigma1, x2+sigma2, x3+sigma3
	out[4], out[5], out[6], out[7] = x4+key[0], x5+key[1], x6+key[2], x7+key[3]
	out[8], out[9], out[10], out[11] = x8+key[4], x9+key[5], x10+key[6], x11+key[7]
	out[12], out[13], out[14], out[15] = x12+counter, x13+nonce[0], x14+nonce[1], x15+nonce[2]
}

// block computes one 64-byte keystream block.
func block(out *[64]byte, key *[8]uint32, counter uint32, nonce *[3]uint32) {
	var w [16]uint32
	core(&w, key, counter, nonce)
	for i := range w {
		binary.LittleEndian.PutUint32(out[4*i:], w[i])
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
	var w [16]uint32
	for len(src) >= 64 {
		core(&w, key, counter, nonce)
		d, s := dst[:64], src[:64]
		for i := range w {
			binary.LittleEndian.PutUint32(d[4*i:], binary.LittleEndian.Uint32(s[4*i:])^w[i])
		}
		dst, src = dst[64:], src[64:]
		counter++
	}
	if len(src) > 0 {
		var ks [64]byte
		block(&ks, key, counter, nonce)
		for i := range src {
			dst[i] = src[i] ^ ks[i]
		}
	}
}
