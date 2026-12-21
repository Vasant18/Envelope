package tls13

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
)

// RFC 8448 signs its CertificateVerify with a real RSA key. Checking that
// signature against the certificate the same trace carries, with the content
// built here, proves the content (the spaces, the context string, the
// transcript hash) is what a conforming server signs.
func TestSignedContentVerifiesRFC8448Signature(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	suite, _ := keysched.SuiteByID(TLSAES128GCMSHA256)
	tx := keysched.NewTranscript(suite)
	for _, m := range [][]byte{tr.ClientHello, tr.ServerHello, tr.EncryptedExtensions, tr.Certificate} {
		tx.Add(m)
	}
	cert, err := x509.ParseCertificate(tr.Certificate[4+1+3+3 : 4+1+3+3+432])
	if err != nil {
		t.Fatal(err)
	}
	sig := tr.CertificateVerify[4+2+2:]
	content := SignedContent(true, tx.Sum())
	if err := Verify(cert.PublicKey, RSAPSSSHA256, content, sig); err != nil {
		t.Fatalf("RFC 8448's own signature did not verify: %v", err)
	}
	// The client's context string gives a different content; the signature is
	// for the server's only.
	if err := Verify(cert.PublicKey, RSAPSSSHA256, SignedContent(false, tx.Sum()), sig); err == nil {
		t.Error("a server signature verified as a client's")
	}
	// So does a transcript that differs by one message.
	tx2 := keysched.NewTranscript(suite)
	for _, m := range [][]byte{tr.ClientHello, tr.ServerHello, tr.Certificate} {
		tx2.Add(m)
	}
	if err := Verify(cert.PublicKey, RSAPSSSHA256, SignedContent(true, tx2.Sum()), sig); err == nil {
		t.Error("a signature verified against a different transcript")
	}
}

func TestSignedContentLayout(t *testing.T) {
	h := bytes.Repeat([]byte{0xab}, 32)
	got := SignedContent(true, h)
	if !bytes.Equal(got[:64], bytes.Repeat([]byte{0x20}, 64)) {
		t.Error("the content does not start with 64 spaces")
	}
	if string(got[64:64+len(serverContext)]) != "TLS 1.3, server CertificateVerify" || got[64+len(serverContext)] != 0 {
		t.Error("the server context string or its zero byte is wrong")
	}
	if !bytes.Equal(got[len(got)-32:], h) || len(got) != 64+33+1+32 {
		t.Errorf("the transcript hash is not at the end: %d bytes", len(got))
	}
	if c := SignedContent(false, h); string(c[64:64+len(clientContext)]) != "TLS 1.3, client CertificateVerify" {
		t.Error("the client context string is wrong")
	}
}

func identities(t *testing.T) map[certs.KeyKind]*certs.Identity {
	t.Helper()
	now := time.Now()
	ca, err := certs.NewCA("Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	out := map[certs.KeyKind]*certs.Identity{}
	for _, k := range []certs.KeyKind{certs.ECDSAP256, certs.ECDSAP384, certs.Ed25519, certs.RSA2048} {
		id, err := ca.IssueServer([]string{"localhost"}, k, now, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		out[k] = id
	}
	return out
}

func TestSignAndVerifyEveryKeyKind(t *testing.T) {
	content := SignedContent(true, bytes.Repeat([]byte{7}, 32))
	want := map[certs.KeyKind][]uint16{
		certs.ECDSAP256: {ECDSAP256SHA256},
		certs.ECDSAP384: {ECDSAP384SHA384},
		certs.Ed25519:   {Ed25519Scheme},
		certs.RSA2048:   {RSAPSSSHA256, RSAPSSSHA384, RSAPSSSHA512},
	}
	for kind, id := range identities(t) {
		for _, scheme := range want[kind] {
			sig, err := Sign(nil, id.Key, scheme, content)
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if err := Verify(id.Key.Public(), scheme, content, sig); err != nil {
				t.Errorf("%s %#04x: %v", kind, scheme, err)
			}
			bad := append([]byte(nil), content...)
			bad[len(bad)-1] ^= 1
			if Verify(id.Key.Public(), scheme, bad, sig) == nil {
				t.Errorf("%s %#04x: a changed content verified", kind, scheme)
			}
			flipped := append([]byte(nil), sig...)
			flipped[len(flipped)/2] ^= 0x80
			if Verify(id.Key.Public(), scheme, content, flipped) == nil {
				t.Errorf("%s %#04x: a changed signature verified", kind, scheme)
			}
			if Verify(id.Key.Public(), scheme, content, sig[:len(sig)-1]) == nil {
				t.Errorf("%s %#04x: a truncated signature verified", kind, scheme)
			}
		}
	}
}

func TestAKeyOnlyMakesItsOwnSchemes(t *testing.T) {
	ids := identities(t)
	content := []byte("content")
	cases := []struct {
		kind   certs.KeyKind
		scheme uint16
	}{
		{certs.ECDSAP256, ECDSAP384SHA384}, // wrong curve
		{certs.ECDSAP384, ECDSAP256SHA256}, // wrong curve
		{certs.ECDSAP256, Ed25519Scheme},   // wrong algorithm
		{certs.Ed25519, ECDSAP256SHA256},   // wrong algorithm
		{certs.RSA2048, ECDSAP256SHA256},   // wrong algorithm
		{certs.ECDSAP256, RSAPSSSHA256},    // wrong algorithm
		{certs.RSA2048, 0x0401},            // PKCS #1 v1.5 is not a TLS 1.3 scheme
		{certs.ECDSAP256, 0x0a0a},          // GREASE
	}
	for _, c := range cases {
		if _, err := Sign(nil, ids[c.kind].Key, c.scheme, content); err == nil {
			t.Errorf("%s signed with %#04x", c.kind, c.scheme)
		}
		if err := Verify(ids[c.kind].Key.Public(), c.scheme, content, []byte("x")); err == nil {
			t.Errorf("%s verified with %#04x", c.kind, c.scheme)
		}
	}
}

func TestSignatureFromAnotherKeyIsRefused(t *testing.T) {
	a := identities(t)
	b := identities(t)
	content := []byte("content")
	for _, kind := range []certs.KeyKind{certs.ECDSAP256, certs.Ed25519, certs.RSA2048} {
		scheme, _ := ChooseSignatureScheme(a[kind].Key.Public(), []uint16{ECDSAP256SHA256, Ed25519Scheme, RSAPSSSHA256})
		sig, err := Sign(nil, a[kind].Key, scheme, content)
		if err != nil {
			t.Fatal(err)
		}
		if Verify(b[kind].Key.Public(), scheme, content, sig) == nil {
			t.Errorf("%s: another key's signature verified", kind)
		}
	}
}

func TestChooseSignatureSchemeFollowsTheClientOrder(t *testing.T) {
	ids := identities(t)
	offered := []uint16{0x0a0a, 0x0201, RSAPSSSHA512, Ed25519Scheme, ECDSAP256SHA256, RSAPSSSHA256}
	for kind, want := range map[certs.KeyKind]uint16{
		certs.RSA2048:   RSAPSSSHA512,
		certs.Ed25519:   Ed25519Scheme,
		certs.ECDSAP256: ECDSAP256SHA256,
	} {
		got, err := ChooseSignatureScheme(ids[kind].Key.Public(), offered)
		if err != nil || got != want {
			t.Errorf("%s: %#04x %v, want %#04x", kind, got, err, want)
		}
	}
	if _, err := ChooseSignatureScheme(ids[certs.ECDSAP384].Key.Public(), offered); err == nil {
		t.Error("a P-384 key was given a scheme the client did not offer")
	}
	if _, err := ChooseSignatureScheme(ids[certs.RSA2048].Key.Public(), nil); err == nil {
		t.Error("a scheme was chosen from an empty list")
	}
	var notAKey crypto.PublicKey = "x"
	if _, err := ChooseSignatureScheme(notAKey, offered); err == nil {
		t.Error("a scheme was chosen for something that is not a key")
	}
}
