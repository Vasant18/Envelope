package lab

import (
	"errors"
	"math/big"
)

// X25519 is RFC 7748's function: scalar multiplication on Curve25519, written
// out with the Montgomery ladder so every step can be read. It uses math/big,
// which takes a different time for different secrets, so it is for learning
// and for checking the real implementation (crypto/ecdh, used everywhere else
// in this project), never for a connection.

var (
	p25519 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	a24    = big.NewInt(121665) // (486662 - 2) / 4
)

// X25519Base is the point every public key is made from: u = 9.
var X25519Base = [32]byte{9}

func decodeLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func encodeLE(x *big.Int) []byte {
	out := make([]byte, 32)
	be := x.Bytes()
	for i, v := range be {
		out[len(be)-1-i] = v
	}
	return out
}

// X25519 returns scalar * point, both 32 bytes. The scalar is clamped (the
// low three bits cleared, bit 254 set, bit 255 cleared) so that it is a
// multiple of the cofactor 8, and the top bit of the point is ignored.
// A point of small order gives 32 zero bytes: callers in a protocol must
// reject that result.
func X25519(scalar, point []byte) ([]byte, error) {
	if len(scalar) != 32 || len(point) != 32 {
		return nil, errors.New("lab: X25519 takes 32-byte scalar and point")
	}
	k := append([]byte(nil), scalar...)
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	kInt := decodeLE(k)

	u := append([]byte(nil), point...)
	u[31] &= 127
	x1 := new(big.Int).Mod(decodeLE(u), p25519)

	mod := func(x *big.Int) *big.Int { return x.Mod(x, p25519) }
	add := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Add(a, b)) }
	sub := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Sub(a, b)) }
	mul := func(a, b *big.Int) *big.Int { return mod(new(big.Int).Mul(a, b)) }

	x2, z2 := big.NewInt(1), big.NewInt(0)
	x3, z3 := new(big.Int).Set(x1), big.NewInt(1)
	swap := uint(0)
	for t := 254; t >= 0; t-- {
		kt := kInt.Bit(t)
		swap ^= kt
		if swap == 1 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = kt

		a := add(x2, z2)
		aa := mul(a, a)
		b := sub(x2, z2)
		bb := mul(b, b)
		e := sub(aa, bb)
		c := add(x3, z3)
		d := sub(x3, z3)
		da := mul(d, a)
		cb := mul(c, b)
		s := add(da, cb)
		x3 = mul(s, s)
		s = sub(da, cb)
		z3 = mul(x1, mul(s, s))
		x2 = mul(aa, bb)
		z2 = mul(e, add(aa, mul(a24, e)))
	}
	if swap == 1 {
		x2, x3 = x3, x2
		z2, z3 = z3, z2
	}

	// x2 / z2, by Fermat's little theorem: z^(p-2) is the inverse of z.
	inv := new(big.Int).Exp(z2, new(big.Int).Sub(p25519, big.NewInt(2)), p25519)
	return encodeLE(mul(x2, inv)), nil
}
