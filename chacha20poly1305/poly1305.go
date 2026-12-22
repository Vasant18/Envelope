package chacha20poly1305

import (
	"encoding/binary"
	"math/bits"
)

// poly1305 is the one-time authenticator of RFC 8439, section 2.5: the
// message, read as 16-byte blocks each with a 1 bit added at the top, is the
// coefficients of a polynomial evaluated at the secret point r modulo
// 2^130 - 5, and the result plus the secret s is the tag.
//
// Numbers are held in three limbs of 44, 44 and 42 bits. A product of two limbs
// is a 128-bit value (bits.Mul64), the sum of three of them fits, and the
// arithmetic is the same instructions whatever the key. A key must never be used
// for two messages.
type poly1305 struct {
	r      [3]uint64
	h      [3]uint64
	pad    [2]uint64
	buf    [16]byte
	filled int
}

const (
	mask44 = 1<<44 - 1
	mask42 = 1<<42 - 1
	// hibitFull is the 1 bit added above a full block, at bit 128: bit 40 of the top limb.
	hibitFull = 1 << 40
)

func newPoly1305(key *[32]byte) *poly1305 {
	p := &poly1305{}
	p.init(key)
	return p
}

// init sets up a poly1305 in place; the AEAD keeps its own on the stack, since
// returning a pointer from newPoly1305 allocates for every record.
func (p *poly1305) init(key *[32]byte) {
	// r is the first half of the key with some bits cleared, so that no
	// carry can overflow.
	t0 := binary.LittleEndian.Uint64(key[0:])
	t1 := binary.LittleEndian.Uint64(key[8:])
	p.r[0] = t0 & 0xffc0fffffff
	p.r[1] = (t0>>44 | t1<<20) & 0xfffffc0ffff
	p.r[2] = (t1 >> 24) & 0x00ffffffc0f
	p.pad[0] = binary.LittleEndian.Uint64(key[16:])
	p.pad[1] = binary.LittleEndian.Uint64(key[24:])
}

// u128 is an unsigned 128-bit number.
type u128 struct{ hi, lo uint64 }

func mul(a, b uint64) u128 {
	hi, lo := bits.Mul64(a, b)
	return u128{hi, lo}
}

func (x u128) add(y u128) u128 {
	lo, c := bits.Add64(x.lo, y.lo, 0)
	hi, _ := bits.Add64(x.hi, y.hi, c)
	return u128{hi, lo}
}

func (x u128) addU64(y uint64) u128 {
	lo, c := bits.Add64(x.lo, y, 0)
	return u128{x.hi + c, lo}
}

// shr44 and shr42 are the carry out of a limb, which fits 64 bits for the sums here.
func (x u128) shr44() uint64 { return x.hi<<20 | x.lo>>44 }
func (x u128) shr42() uint64 { return x.hi<<22 | x.lo>>42 }

// blocks absorbs whole 16-byte blocks. hibit is hibitFull for a full block (the
// extra 1 bit at position 128) and 0 for the final partial block, which has
// its 1 byte written into the data instead.
func (p *poly1305) blocks(m []byte, hibit uint64) {
	r0, r1, r2 := p.r[0], p.r[1], p.r[2]
	// 2^130 = 5 mod p, and limb 2 starts at bit 88, so a product that lands at
	// bit 132 or 176 folds back as 5 << 2 times the limb.
	s1, s2 := r1*(5<<2), r2*(5<<2)
	h0, h1, h2 := p.h[0], p.h[1], p.h[2]

	for len(m) >= 16 {
		t0 := binary.LittleEndian.Uint64(m[0:])
		t1 := binary.LittleEndian.Uint64(m[8:])
		h0 += t0 & mask44
		h1 += (t0>>44 | t1<<20) & mask44
		h2 += (t1>>24)&mask42 | hibit

		d0 := mul(h0, r0).add(mul(h1, s2)).add(mul(h2, s1))
		d1 := mul(h0, r1).add(mul(h1, r0)).add(mul(h2, s2))
		d2 := mul(h0, r2).add(mul(h1, r1)).add(mul(h2, r0))

		c := d0.shr44()
		h0 = d0.lo & mask44
		d1 = d1.addU64(c)
		c = d1.shr44()
		h1 = d1.lo & mask44
		d2 = d2.addU64(c)
		c = d2.shr42()
		h2 = d2.lo & mask42
		h0 += c * 5
		c = h0 >> 44
		h0 &= mask44
		h1 += c

		m = m[16:]
	}
	p.h[0], p.h[1], p.h[2] = h0, h1, h2
}

// Write absorbs message bytes.
func (p *poly1305) Write(m []byte) {
	if p.filled > 0 {
		n := copy(p.buf[p.filled:], m)
		p.filled += n
		m = m[n:]
		if p.filled < 16 {
			return
		}
		p.blocks(p.buf[:], hibitFull)
		p.filled = 0
	}
	if whole := len(m) &^ 15; whole > 0 {
		p.blocks(m[:whole], hibitFull)
		m = m[whole:]
	}
	p.filled = copy(p.buf[:], m)
}

// Sum finishes the message and returns the 16-byte tag.
func (p *poly1305) Sum() (tag [16]byte) {
	if p.filled > 0 {
		// The last block is short: a 1 byte after the data, zeros after that.
		p.buf[p.filled] = 1
		for i := p.filled + 1; i < 16; i++ {
			p.buf[i] = 0
		}
		p.blocks(p.buf[:], 0)
	}
	h0, h1, h2 := p.h[0], p.h[1], p.h[2]

	// Carry all the way round, twice, so every limb is in range.
	c := h1 >> 44
	h1 &= mask44
	h2 += c
	c = h2 >> 42
	h2 &= mask42
	h0 += c * 5
	c = h0 >> 44
	h0 &= mask44
	h1 += c
	c = h1 >> 44
	h1 &= mask44
	h2 += c
	c = h2 >> 42
	h2 &= mask42
	h0 += c * 5
	c = h0 >> 44
	h0 &= mask44
	h1 += c

	// Compute h - (2^130 - 5) as g, and keep it if h was not smaller.
	g0 := h0 + 5
	c = g0 >> 44
	g0 &= mask44
	g1 := h1 + c
	c = g1 >> 44
	g1 &= mask44
	g2 := h2 + c - (1 << 42)

	// g2's top bit is set when the subtraction went below zero.
	keepG := (g2 >> 63) - 1 // all ones if h >= p, else zero
	g0 &= keepG
	g1 &= keepG
	g2 &= keepG
	keepH := ^keepG
	h0 = h0&keepH | g0
	h1 = h1&keepH | g1
	h2 = h2&keepH | g2

	// h mod 2^128, as two 64-bit words, plus s mod 2^128.
	lo := h0 | h1<<44
	hi := h1>>20 | h2<<24
	lo, carry := bits.Add64(lo, p.pad[0], 0)
	hi, _ = bits.Add64(hi, p.pad[1], carry)
	binary.LittleEndian.PutUint64(tag[0:], lo)
	binary.LittleEndian.PutUint64(tag[8:], hi)
	return tag
}
