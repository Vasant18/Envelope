package lab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"
)

// The worked example from the ChatGPT session: a = 6, b = 15.
func TestToyGroupMatchesWorkedExample(t *testing.T) {
	a, b := big.NewInt(6), big.NewInt(15)
	A, B := Toy.Public(a), Toy.Public(b)
	if A.Int64() != 8 || B.Int64() != 19 {
		t.Fatalf("A=%v B=%v, want 8 and 19", A, B)
	}
	sa, err := Toy.Shared(a, B)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := Toy.Shared(b, A)
	if err != nil {
		t.Fatal(err)
	}
	if sa.Int64() != 2 || sb.Int64() != 2 {
		t.Fatalf("secrets %v and %v, want 2 and 2", sa, sb)
	}
}

func TestToyDiscreteLogIsInstant(t *testing.T) {
	A := Toy.Public(big.NewInt(6))
	x, _, err := Toy.DiscreteLog(A, 100)
	if err != nil {
		t.Fatal(err)
	}
	// x need not equal 6; it only has to give the same secret.
	B := Toy.Public(big.NewInt(15))
	want, _ := Toy.Shared(big.NewInt(6), B)
	got, _ := Toy.Shared(x, B)
	if got.Cmp(want) != 0 {
		t.Fatalf("attacker's secret %v, real %v", got, want)
	}
}

func TestMODP2048Agrees(t *testing.T) {
	a, err := MODP2048.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MODP2048.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := MODP2048.Shared(a, MODP2048.Public(b))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := MODP2048.Shared(b, MODP2048.Public(a))
	if err != nil {
		t.Fatal(err)
	}
	if sa.Cmp(sb) != 0 {
		t.Fatal("2048-bit secrets differ")
	}
	// RFC 3526 primes are safe primes: (p-1)/2 is prime too. A typo in the
	// constant would break this.
	q := new(big.Int).Rsh(MODP2048.P, 1)
	if !MODP2048.P.ProbablyPrime(20) || !q.ProbablyPrime(20) || MODP2048.P.BitLen() != 2048 {
		t.Fatal("group 14 prime is wrong")
	}
}

func TestSharedRejectsDegenerateShares(t *testing.T) {
	p1 := new(big.Int).Sub(Toy.P, big.NewInt(1))
	for _, bad := range []*big.Int{big.NewInt(0), big.NewInt(1), p1, Toy.P} {
		if _, err := Toy.Shared(big.NewInt(6), bad); err == nil {
			t.Errorf("share %v accepted", bad)
		}
	}
}

func TestX25519PartiesAgree(t *testing.T) {
	a, _ := NewParty("a")
	b, _ := NewParty("b")
	if len(a.Share()) != 32 {
		t.Fatalf("share is %d bytes, want 32", len(a.Share()))
	}
	sa, err := a.Secret(b.Share())
	if err != nil {
		t.Fatal(err)
	}
	sb, err := b.Secret(a.Share())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sa, sb) {
		t.Fatal("X25519 secrets differ")
	}
}

func TestUnauthenticatedMITMReadsEverything(t *testing.T) {
	msg := []byte("card=4111111111111111&cvv=123")
	r, err := UnauthenticatedMITM(msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(r.AliceSecret, r.BobSecret) {
		t.Fatal("Alice and Bob share a secret; Mallory was not in the middle")
	}
	if !bytes.Equal(r.AliceSecret, r.MalloryAlice) || !bytes.Equal(r.BobSecret, r.MalloryBob) {
		t.Fatal("Mallory does not hold both secrets")
	}
	if !bytes.Equal(r.Stolen, msg) || !bytes.Equal(r.Delivered, msg) {
		t.Fatal("message was not read and passed on unchanged")
	}
}

func TestSignatureStopsMITM(t *testing.T) {
	forwarded, ownKey, err := AuthenticatedMITM()
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(forwarded, ErrBadSignature) || !errors.Is(ownKey, ErrBadSignature) {
		t.Fatalf("forwarded=%v ownKey=%v, want both rejected", forwarded, ownKey)
	}
}

func TestSignatureCoversBothShares(t *testing.T) {
	pub, id, _ := ed25519.GenerateKey(rand.Reader)
	c, s := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sig := SignShares(id, c, s)
	if err := VerifyShares(pub, c, s, sig); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{3}, 32)
	if VerifyShares(pub, other, s, sig) == nil {
		t.Error("signature accepted for a different client share")
	}
	if VerifyShares(pub, c, other, sig) == nil {
		t.Error("signature accepted for a different server share")
	}
	if VerifyShares(pub, s, c, sig) == nil {
		t.Error("signature accepted with the shares swapped")
	}
}

func TestAEADDetectsEveryFlippedBit(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 16)
	nonce := make([]byte, 12)
	aad := []byte("record header")
	sealed, err := Seal(key, nonce, []byte("POST /login password=secret123"), aad)
	if err != nil {
		t.Fatal(err)
	}
	for i := range len(sealed) * 8 {
		bad := bytes.Clone(sealed)
		bad[i/8] ^= 1 << (i % 8)
		if _, err := Open(key, nonce, bad, aad); err == nil {
			t.Fatalf("flipped bit %d accepted", i)
		}
	}
	if _, err := Open(key, nonce, sealed, []byte("record headeR")); err == nil {
		t.Fatal("changed aad accepted")
	}
	wrong := bytes.Clone(key)
	wrong[0] ^= 1
	if _, err := Open(wrong, nonce, sealed, aad); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestNonceReuseLeaksPlaintextXOR(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 16)
	nonce := make([]byte, 12)
	p1 := []byte("password=secret123")
	p2 := []byte("password=hunter2!!")
	c1, _ := Seal(key, nonce, p1, nil)
	c2, _ := Seal(key, nonce, p2, nil)
	if !bytes.Equal(XOR(c1[:len(p1)], c2[:len(p2)]), XOR(p1, p2)) {
		t.Fatal("ciphertext XOR differs from plaintext XOR")
	}
	// Knowing one plaintext gives the other, with no key.
	if !bytes.Equal(XOR(XOR(c1, c2), p1), p2) {
		t.Fatal("could not recover p2 from p1")
	}
}
