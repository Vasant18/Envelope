// Package lab holds the L0 crypto lab: small, readable versions of the ideas
// TLS is built from. Nothing here is used on the real TLS path.
package lab

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// Group is a finite-field Diffie-Hellman group: arithmetic mod a prime P,
// with generator G. Both are public.
type Group struct {
	Name string
	P    *big.Int
	G    *big.Int
}

// Toy is the textbook group with p = 23, g = 5. Learning only: its discrete
// log takes microseconds.
var Toy = Group{Name: "toy (p=23)", P: big.NewInt(23), G: big.NewInt(5)}

// MODP2048 is RFC 3526 group 14, the 2048-bit group TLS 1.2 servers used
// for finite-field DHE.
var MODP2048 = Group{
	Name: "RFC 3526 group 14 (2048-bit)",
	P: mustHex("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
		"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
		"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
		"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
		"15728E5A8AACAA68FFFFFFFFFFFFFFFF"),
	G: big.NewInt(2),
}

func mustHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("lab: bad hex constant")
	}
	return n
}

// Public returns g^priv mod p, the share that goes on the wire.
func (g Group) Public(priv *big.Int) *big.Int {
	return new(big.Int).Exp(g.G, priv, g.P)
}

// Shared returns peerPublic^priv mod p. Both sides get g^(ab).
func (g Group) Shared(priv, peerPublic *big.Int) (*big.Int, error) {
	// 0, 1 and p-1 force the secret into a set of at most two values.
	one := big.NewInt(1)
	pMinus1 := new(big.Int).Sub(g.P, one)
	if peerPublic.Cmp(one) <= 0 || peerPublic.Cmp(pMinus1) >= 0 {
		return nil, errors.New("lab: peer public share out of range")
	}
	return new(big.Int).Exp(peerPublic, priv, g.P), nil
}

// GenerateKey picks a private value in [2, p-2].
func (g Group) GenerateKey(r io.Reader) (*big.Int, error) {
	limit := new(big.Int).Sub(g.P, big.NewInt(3))
	n, err := rand.Int(r, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(2)), nil
}

// DiscreteLog is the attacker's job: find x with g^x = public by trying
// every x. Any such x gives the same shared secret as the real private
// value. It gives up after maxTries.
func (g Group) DiscreteLog(public *big.Int, maxTries uint64) (*big.Int, uint64, error) {
	cur := big.NewInt(1)
	for x := uint64(0); x < maxTries; x++ {
		if cur.Cmp(public) == 0 {
			return new(big.Int).SetUint64(x), x + 1, nil
		}
		cur.Mul(cur, g.G).Mod(cur, g.P)
	}
	return nil, maxTries, fmt.Errorf("lab: no discrete log in %d tries", maxTries)
}

// RandomGroup returns a group over a random prime of the given size, for
// timing the brute force as the numbers grow.
func RandomGroup(r io.Reader, bits int) (Group, error) {
	p, err := rand.Prime(r, bits)
	if err != nil {
		return Group{}, err
	}
	return Group{Name: fmt.Sprintf("%d-bit prime", bits), P: p, G: big.NewInt(2)}, nil
}
