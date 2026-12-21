package lab

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The test vectors of RFC 7748, section 5.2.
func TestX25519RFC7748Vectors(t *testing.T) {
	cases := []struct{ scalar, u, want string }{
		{"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
			"e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
			"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"},
		{"4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
			"e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
			"95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"},
	}
	for i, c := range cases {
		got, err := X25519(unhex(t, c.scalar), unhex(t, c.u))
		if err != nil || hex.EncodeToString(got) != c.want {
			t.Errorf("vector %d: %x, want %s (%v)", i+1, got, c.want, err)
		}
	}
}

// RFC 7748, section 5.2: start with k = u = 9 and feed each output back in as
// both the scalar and the point.
func TestX25519IteratedVectors(t *testing.T) {
	k := append([]byte(nil), X25519Base[:]...)
	u := append([]byte(nil), X25519Base[:]...)
	step := func() {
		out, err := X25519(k, u)
		if err != nil {
			t.Fatal(err)
		}
		u, k = k, out
	}
	step()
	if got, want := hex.EncodeToString(k), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"; got != want {
		t.Errorf("after 1 iteration: %s, want %s", got, want)
	}
	for i := 1; i < 1000; i++ {
		step()
	}
	if got, want := hex.EncodeToString(k), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"; got != want {
		t.Errorf("after 1000 iterations: %s, want %s", got, want)
	}
}

// RFC 7748, section 6.1: a complete Diffie-Hellman exchange.
func TestX25519DiffieHellmanExample(t *testing.T) {
	alicePriv := unhex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bobPriv := unhex(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	alicePub, _ := X25519(alicePriv, X25519Base[:])
	bobPub, _ := X25519(bobPriv, X25519Base[:])
	if hex.EncodeToString(alicePub) != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" {
		t.Errorf("Alice's public key %x", alicePub)
	}
	if hex.EncodeToString(bobPub) != "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f" {
		t.Errorf("Bob's public key %x", bobPub)
	}
	s1, _ := X25519(alicePriv, bobPub)
	s2, _ := X25519(bobPriv, alicePub)
	want := "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	if hex.EncodeToString(s1) != want || hex.EncodeToString(s2) != want {
		t.Errorf("shared secrets %x and %x, want %s", s1, s2, want)
	}
}

// The real implementation, on random inputs the RFC does not list.
func TestX25519AgreesWithTheStandardLibrary(t *testing.T) {
	for i := 0; i < 200; i++ {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := X25519(priv.Bytes(), X25519Base[:])
		if !bytes.Equal(pub, priv.PublicKey().Bytes()) {
			t.Fatalf("public key differs: %x vs %x", pub, priv.PublicKey().Bytes())
		}
		want, err := priv.ECDH(peer.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		got, _ := X25519(priv.Bytes(), peer.PublicKey().Bytes())
		if !bytes.Equal(got, want) {
			t.Fatalf("shared secret differs: %x vs %x", got, want)
		}
	}
}

// Any 32 bytes are a point: the stdlib accepts them and so must this. That
// includes values at or above p, and values with the top bit set.
func TestX25519OnArbitraryPoints(t *testing.T) {
	for i := 0; i < 200; i++ {
		priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
		u := make([]byte, 32)
		rand.Read(u)
		peer, err := ecdh.X25519().NewPublicKey(u)
		if err != nil {
			t.Fatal(err)
		}
		want, err := priv.ECDH(peer)
		if err != nil {
			continue // a point of small order, covered below
		}
		got, _ := X25519(priv.Bytes(), u)
		if !bytes.Equal(got, want) {
			t.Fatalf("point %x: %x vs %x", u, got, want)
		}
	}

	// The top bit of u is ignored, and u is taken mod p.
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	peer, _ := ecdh.X25519().GenerateKey(rand.Reader)
	u := peer.PublicKey().Bytes()
	plain, _ := X25519(priv.Bytes(), u)
	withTop := append([]byte(nil), u...)
	withTop[31] |= 0x80
	if got, _ := X25519(priv.Bytes(), withTop); !bytes.Equal(got, plain) {
		t.Error("the top bit of u changed the result")
	}
	// 9 + p still fits in 255 bits, and is the same point as 9.
	nine, _ := X25519(priv.Bytes(), X25519Base[:])
	aboveP := encodeLE(new(big.Int).Add(big.NewInt(9), p25519))
	if got, _ := X25519(priv.Bytes(), aboveP); !bytes.Equal(got, nine) {
		t.Error("u = 9 + p gave a different result from u = 9")
	}
}

// The bits clamping clears or sets do not change the result: two scalars that
// differ only there are the same key.
func TestX25519ClampsTheScalar(t *testing.T) {
	k := make([]byte, 32)
	rand.Read(k)
	u := make([]byte, 32)
	rand.Read(u)
	a, _ := X25519(k, u)
	other := append([]byte(nil), k...)
	other[0] ^= 0x07  // the three low bits
	other[31] ^= 0x80 // bit 255
	other[31] ^= 0x40 // bit 254
	b, _ := X25519(other, u)
	if !bytes.Equal(a, b) {
		t.Error("scalars equal after clamping gave different results")
	}
	flipped := append([]byte(nil), k...)
	flipped[5] ^= 1
	if c, _ := X25519(flipped, u); bytes.Equal(a, c) {
		t.Error("a bit that is not clamped did not change the result")
	}
}

// A point of small order sends every clamped scalar, a multiple of 8, to the
// point at infinity, which the function encodes as zeros. A protocol must
// refuse a shared secret like that: the stdlib returns an error for it.
func TestX25519SmallOrderPoints(t *testing.T) {
	bad := []*big.Int{
		big.NewInt(0),
		big.NewInt(1),
		mustInt("325606250916557431795983626356110631294008115727848805560023387167927233504"),
		mustInt("39382357235489614581723060781553021112529911719440698176882885853963445705823"),
		new(big.Int).Sub(p25519, big.NewInt(1)),
		p25519,
		new(big.Int).Add(p25519, big.NewInt(1)),
	}
	zero := make([]byte, 32)
	for _, u := range bad {
		point := encodeLE(u)
		for i := 0; i < 5; i++ {
			priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
			got, _ := X25519(priv.Bytes(), point)
			if !bytes.Equal(got, zero) {
				t.Fatalf("small-order point %v gave %x", u, got)
			}
			peer, err := ecdh.X25519().NewPublicKey(point)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := priv.ECDH(peer); err == nil {
				t.Fatalf("the stdlib accepted the small-order point %v", u)
			}
		}
	}
}

func mustInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad integer")
	}
	return n
}

func TestX25519RejectsWrongLengths(t *testing.T) {
	if _, err := X25519(make([]byte, 31), make([]byte, 32)); err == nil {
		t.Error("31-byte scalar accepted")
	}
	if _, err := X25519(make([]byte, 32), make([]byte, 33)); err == nil {
		t.Error("33-byte point accepted")
	}
}
