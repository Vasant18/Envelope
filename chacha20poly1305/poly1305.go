package chacha20poly1305

import "encoding/binary"

// poly1305 is the one-time authenticator of RFC 8439, section 2.5: the
// message, read as 16-byte blocks each with a 1 bit added at the top, is the
// coefficients of a polynomial evaluated at the secret point r modulo
// 2^130 - 5, and the result plus the secret s is the tag.
//
// Numbers are held in five limbs of 26 bits, so a product of two limbs, and
// the sum of five of them, fits a uint64 and the arithmetic is the same
// instructions whatever the key. A key must never be used for two messages.
type poly1305 struct {
	r      [5]uint32
	h      [5]uint32
	pad    [4]uint32
	buf    [16]byte
	filled int
}

func newPoly1305(key *[32]byte) *poly1305 {
	p := &poly1305{}
	// r is the first half of the key with some bits cleared, so that no
	// carry can overflow.
	p.r[0] = binary.LittleEndian.Uint32(key[0:]) & 0x3ffffff
	p.r[1] = (binary.LittleEndian.Uint32(key[3:]) >> 2) & 0x3ffff03
	p.r[2] = (binary.LittleEndian.Uint32(key[6:]) >> 4) & 0x3ffc0ff
	p.r[3] = (binary.LittleEndian.Uint32(key[9:]) >> 6) & 0x3f03fff
	p.r[4] = (binary.LittleEndian.Uint32(key[12:]) >> 8) & 0x00fffff
	for i := range p.pad {
		p.pad[i] = binary.LittleEndian.Uint32(key[16+4*i:])
	}
	return p
}

// blocks absorbs whole 16-byte blocks. hibit is 1<<24 for a full block (the
// extra 1 bit at position 128) and 0 for the final partial block, which has
// its 1 byte written into the data instead.
func (p *poly1305) blocks(m []byte, hibit uint32) {
	const mask = 0x3ffffff
	r0, r1, r2, r3, r4 := uint64(p.r[0]), uint64(p.r[1]), uint64(p.r[2]), uint64(p.r[3]), uint64(p.r[4])
	s1, s2, s3, s4 := r1*5, r2*5, r3*5, r4*5
	h0, h1, h2, h3, h4 := p.h[0], p.h[1], p.h[2], p.h[3], p.h[4]

	for len(m) >= 16 {
		// h += block
		h0 += binary.LittleEndian.Uint32(m[0:]) & mask
		h1 += (binary.LittleEndian.Uint32(m[3:]) >> 2) & mask
		h2 += (binary.LittleEndian.Uint32(m[6:]) >> 4) & mask
		h3 += (binary.LittleEndian.Uint32(m[9:]) >> 6) & mask
		h4 += (binary.LittleEndian.Uint32(m[12:]) >> 8) | hibit

		// h *= r, reduced: a carry out of the top limb is worth 5 in the bottom.
		d0 := uint64(h0)*r0 + uint64(h1)*s4 + uint64(h2)*s3 + uint64(h3)*s2 + uint64(h4)*s1
		d1 := uint64(h0)*r1 + uint64(h1)*r0 + uint64(h2)*s4 + uint64(h3)*s3 + uint64(h4)*s2
		d2 := uint64(h0)*r2 + uint64(h1)*r1 + uint64(h2)*r0 + uint64(h3)*s4 + uint64(h4)*s3
		d3 := uint64(h0)*r3 + uint64(h1)*r2 + uint64(h2)*r1 + uint64(h3)*r0 + uint64(h4)*s4
		d4 := uint64(h0)*r4 + uint64(h1)*r3 + uint64(h2)*r2 + uint64(h3)*r1 + uint64(h4)*r0

		c := d0 >> 26
		h0 = uint32(d0) & mask
		d1 += c
		c = d1 >> 26
		h1 = uint32(d1) & mask
		d2 += c
		c = d2 >> 26
		h2 = uint32(d2) & mask
		d3 += c
		c = d3 >> 26
		h3 = uint32(d3) & mask
		d4 += c
		c = d4 >> 26
		h4 = uint32(d4) & mask
		h0 += uint32(c) * 5
		c32 := h0 >> 26
		h0 &= mask
		h1 += c32

		m = m[16:]
	}
	p.h[0], p.h[1], p.h[2], p.h[3], p.h[4] = h0, h1, h2, h3, h4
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
		p.blocks(p.buf[:], 1<<24)
		p.filled = 0
	}
	if whole := len(m) &^ 15; whole > 0 {
		p.blocks(m[:whole], 1<<24)
		m = m[whole:]
	}
	p.filled = copy(p.buf[:], m)
}

// Sum finishes the message and returns the 16-byte tag.
func (p *poly1305) Sum() (tag [16]byte) {
	const mask = 0x3ffffff
	if p.filled > 0 {
		// The last block is short: a 1 byte after the data, zeros after that.
		p.buf[p.filled] = 1
		for i := p.filled + 1; i < 16; i++ {
			p.buf[i] = 0
		}
		p.blocks(p.buf[:], 0)
	}
	h0, h1, h2, h3, h4 := p.h[0], p.h[1], p.h[2], p.h[3], p.h[4]

	// Carry all the way round.
	c := h1 >> 26
	h1 &= mask
	h2 += c
	c = h2 >> 26
	h2 &= mask
	h3 += c
	c = h3 >> 26
	h3 &= mask
	h4 += c
	c = h4 >> 26
	h4 &= mask
	h0 += c * 5
	c = h0 >> 26
	h0 &= mask
	h1 += c

	// Compute h - (2^130 - 5) as g, and keep it if h was not smaller.
	g0 := h0 + 5
	c = g0 >> 26
	g0 &= mask
	g1 := h1 + c
	c = g1 >> 26
	g1 &= mask
	g2 := h2 + c
	c = g2 >> 26
	g2 &= mask
	g3 := h3 + c
	c = g3 >> 26
	g3 &= mask
	g4 := h4 + c - (1 << 26)

	// g4's top bit is set when the subtraction went below zero.
	keepG := (g4 >> 31) - 1 // all ones if h >= p, else zero
	g0 &= keepG
	g1 &= keepG
	g2 &= keepG
	g3 &= keepG
	g4 &= keepG
	keepH := ^keepG
	h0 = h0&keepH | g0
	h1 = h1&keepH | g1
	h2 = h2&keepH | g2
	h3 = h3&keepH | g3
	h4 = h4&keepH | g4

	// h mod 2^128, as four 32-bit words.
	w0 := h0 | h1<<26
	w1 := h1>>6 | h2<<20
	w2 := h2>>12 | h3<<14
	w3 := h3>>18 | h4<<8

	// Add s, mod 2^128.
	f := uint64(w0) + uint64(p.pad[0])
	binary.LittleEndian.PutUint32(tag[0:], uint32(f))
	f = uint64(w1) + uint64(p.pad[1]) + f>>32
	binary.LittleEndian.PutUint32(tag[4:], uint32(f))
	f = uint64(w2) + uint64(p.pad[2]) + f>>32
	binary.LittleEndian.PutUint32(tag[8:], uint32(f))
	f = uint64(w3) + uint64(p.pad[3]) + f>>32
	binary.LittleEndian.PutUint32(tag[12:], uint32(f))
	return tag
}
