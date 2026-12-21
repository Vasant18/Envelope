package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"

	"github.com/Vasant18/Envelope/lab"
)

func runLab(args []string) error {
	parts := map[string]func() error{
		"dh":     labDH,
		"brute":  labBrute,
		"mitm":   labMITM,
		"aead":   labAEAD,
		"x25519": labX25519,
	}
	order := []string{"dh", "brute", "mitm", "aead", "x25519"}
	if len(args) > 0 {
		f, ok := parts[args[0]]
		if !ok {
			return fmt.Errorf("lab: unknown part %q (want dh, brute, mitm, aead or x25519)", args[0])
		}
		return f()
	}
	for i, name := range order {
		if i > 0 {
			fmt.Println()
		}
		if err := parts[name](); err != nil {
			return err
		}
	}
	return nil
}

func heading(s string) {
	fmt.Printf("== %s ==\n", s)
}

func short(b []byte) string {
	if len(b) <= 16 {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(b[:8]) + "…" + hex.EncodeToString(b[len(b)-8:])
}

func labDH() error {
	heading("Diffie-Hellman with p = 23, g = 5")
	g := lab.Toy
	a, b := big.NewInt(6), big.NewInt(15)
	A, B := g.Public(a), g.Public(b)
	sa, err := g.Shared(a, B)
	if err != nil {
		return err
	}
	sb, err := g.Shared(b, A)
	if err != nil {
		return err
	}
	fmt.Printf("browser: private a = %v, sends A = 5^%v mod 23 = %v\n", a, a, A)
	fmt.Printf("server:  private b = %v, sends B = 5^%v mod 23 = %v\n", b, b, B)
	fmt.Printf("browser: S = B^a mod 23 = %v^%v mod 23 = %v\n", B, a, sa)
	fmt.Printf("server:  S = A^b mod 23 = %v^%v mod 23 = %v\n", A, b, sb)
	fmt.Println("on the wire: 23, 5, 8, 19. Never on the wire: 6, 15, 2.")

	fmt.Println()
	heading("The same code with " + lab.MODP2048.Name)
	g = lab.MODP2048
	a, err = g.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	b, err = g.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	A, B = g.Public(a), g.Public(b)
	if sa, err = g.Shared(a, B); err != nil {
		return err
	}
	if sb, err = g.Shared(b, A); err != nil {
		return err
	}
	fmt.Printf("A = %s (%d bytes)\n", short(A.Bytes()), len(A.Bytes()))
	fmt.Printf("B = %s (%d bytes)\n", short(B.Bytes()), len(B.Bytes()))
	fmt.Printf("S = %s, both sides equal: %v\n", short(sa.Bytes()), sa.Cmp(sb) == 0)

	fmt.Println()
	heading("X25519, the key exchange TLS 1.3 uses")
	alice, err := lab.NewParty("browser")
	if err != nil {
		return err
	}
	bob, err := lab.NewParty("server")
	if err != nil {
		return err
	}
	s1, err := alice.Secret(bob.Share())
	if err != nil {
		return err
	}
	s2, err := bob.Secret(alice.Share())
	if err != nil {
		return err
	}
	fmt.Printf("ClientHello key_share: %s\n", hex.EncodeToString(alice.Share()))
	fmt.Printf("ServerHello key_share: %s\n", hex.EncodeToString(bob.Share()))
	fmt.Printf("shared secret:         %s, equal: %v\n", hex.EncodeToString(s1), bytes.Equal(s1, s2))
	fmt.Println("32 bytes each: these are the key_exchange values openssl -trace shows.")
	return nil
}

func labBrute() error {
	heading("The attacker's job: find a from A by trying every value")
	x, tries, err := lab.Toy.DiscreteLog(big.NewInt(8), 100)
	if err != nil {
		return err
	}
	fmt.Printf("p = 23: g^%v = 8 found in %d tries\n", x, tries)

	var perTry time.Duration
	for _, bits := range []int{16, 20, 24} {
		g, err := lab.RandomGroup(rand.Reader, bits)
		if err != nil {
			return err
		}
		priv, err := g.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		start := time.Now()
		_, tries, err := g.DiscreteLog(g.Public(priv), 1<<bits)
		elapsed := time.Since(start)
		if err != nil {
			return err
		}
		perTry = elapsed / time.Duration(tries)
		fmt.Printf("%2d-bit prime: %9d tries, %v\n", bits, tries, elapsed.Round(time.Millisecond))
	}
	fmt.Printf("about %v per try; every extra bit doubles the work.\n", perTry)
	fmt.Println("A 2048-bit prime would need up to 2^2047 tries. Smarter attacks than")
	fmt.Println("this exist (the number field sieve), which is why 2048-bit DH counts as")
	fmt.Println("about 112-bit security and X25519 as about 128-bit: still out of reach.")
	return nil
}

func labMITM() error {
	heading("Plain DH with Mallory in the middle")
	msg := []byte("card=4111111111111111&cvv=123")
	r, err := lab.UnauthenticatedMITM(msg)
	if err != nil {
		return err
	}
	fmt.Printf("Alice's secret:         %s\n", short(r.AliceSecret))
	fmt.Printf("Mallory's, with Alice:  %s\n", short(r.MalloryAlice))
	fmt.Printf("Bob's secret:           %s\n", short(r.BobSecret))
	fmt.Printf("Mallory's, with Bob:    %s\n", short(r.MalloryBob))
	fmt.Printf("Mallory read:  %q\n", r.Stolen)
	fmt.Printf("Bob received:  %q\n", r.Delivered)
	fmt.Println("Both ends got working encryption. Neither can tell Mallory read it.")

	fmt.Println()
	heading("Bob signs the shares; Alice knows Bob's key (his certificate)")
	forwarded, ownKey, err := lab.AuthenticatedMITM()
	if err != nil {
		return err
	}
	fmt.Printf("Mallory forwards Bob's signature: %v\n", forwarded)
	fmt.Printf("Mallory signs with her own key:   %v\n", ownKey)
	fmt.Println("Bob's signature covers the shares he saw, which are not the ones")
	fmt.Println("Alice saw, and Mallory cannot sign as Bob. TLS 1.3 does this in")
	fmt.Println("CertificateVerify, over a hash of every handshake message.")
	return nil
}

func labAEAD() error {
	heading("AES-128-GCM: secrecy and tamper detection in one step")
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	nonce := make([]byte, 12)
	aad := []byte{0x17, 0x03, 0x03, 0x00, 0x2e}
	plain := []byte("POST /login password=secret123")
	sealed, err := lab.Seal(key, nonce, plain, aad)
	if err != nil {
		return err
	}
	fmt.Printf("plaintext:  %q (%d bytes)\n", plain, len(plain))
	fmt.Printf("sealed:     %s (%d bytes: ciphertext + 16-byte tag)\n", short(sealed), len(sealed))

	bad := bytes.Clone(sealed)
	bad[3] ^= 0x01
	_, err = lab.Open(key, nonce, bad, aad)
	fmt.Printf("flip 1 bit: %v\n", err)
	_, err = lab.Open(key, nonce, sealed, []byte{0x17, 0x03, 0x03, 0x00, 0x2f})
	fmt.Printf("change the header it covers: %v\n", err)
	got, err := lab.Open(key, nonce, sealed, aad)
	if err != nil {
		return err
	}
	fmt.Printf("untouched:  %q\n", got)

	fmt.Println()
	heading("Reuse a nonce once, and the key stops protecting anything")
	p1 := []byte("password=secret123")
	p2 := []byte("password=hunter2!!")
	c1, err := lab.Seal(key, nonce, p1, nil)
	if err != nil {
		return err
	}
	c2, err := lab.Seal(key, nonce, p2, nil)
	if err != nil {
		return err
	}
	fmt.Printf("two messages, same key, same nonce. An eavesdropper who guesses\n")
	fmt.Printf("the first is %q recovers the second: %q\n", p1, lab.XOR(lab.XOR(c1, c2), p1))
	fmt.Println("TLS makes every nonce unique: per-record IV XOR the record's sequence number.")
	return nil
}

func labX25519() error {
	heading("X25519 by hand: the Montgomery ladder of RFC 7748, section 6.1")
	alice, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bob, _ := hex.DecodeString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	alicePub, err := lab.X25519(alice, lab.X25519Base[:])
	if err != nil {
		return err
	}
	bobPub, err := lab.X25519(bob, lab.X25519Base[:])
	if err != nil {
		return err
	}
	s1, _ := lab.X25519(alice, bobPub)
	s2, _ := lab.X25519(bob, alicePub)
	fmt.Printf("Alice's private value  %s\n", hex.EncodeToString(alice))
	fmt.Printf("Alice's public share A %s   (her value times the base point u = 9)\n", hex.EncodeToString(alicePub))
	fmt.Printf("Bob's public share B   %s\n", hex.EncodeToString(bobPub))
	fmt.Printf("Alice: a * B           %s\n", hex.EncodeToString(s1))
	fmt.Printf("Bob:   b * A           %s\n", hex.EncodeToString(s2))
	fmt.Printf("equal: %v; the RFC's published secret is 4a5d9d5b…1e161742\n", bytes.Equal(s1, s2))

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	want, err := priv.ECDH(peer.PublicKey())
	if err != nil {
		return err
	}
	got, err := lab.X25519(priv.Bytes(), peer.PublicKey().Bytes())
	if err != nil {
		return err
	}
	fmt.Printf("\nOn a random pair, the hand-written ladder and crypto/ecdh agree: %v\n", bytes.Equal(got, want))
	fmt.Println("The ladder does 255 steps of a few field multiplications mod 2^255-19;")
	fmt.Println("it uses math/big and is not constant-time, so connections use crypto/ecdh.")
	return nil
}
