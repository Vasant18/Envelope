package tls13

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"github.com/Vasant18/Envelope/handshake"
)

// Signature schemes this code signs and verifies. RSA keys use PSS; the
// PKCS #1 v1.5 schemes are not allowed in TLS 1.3 handshake signatures.
const (
	ECDSAP256SHA256 uint16 = 0x0403
	ECDSAP384SHA384 uint16 = 0x0503
	ECDSAP521SHA512 uint16 = 0x0603
	Ed25519Scheme   uint16 = 0x0807
	RSAPSSSHA256    uint16 = 0x0804
	RSAPSSSHA384    uint16 = 0x0805
	RSAPSSSHA512    uint16 = 0x0806
)

type scheme struct {
	id   uint16
	hash crypto.Hash // zero for Ed25519, which hashes inside the algorithm
	// curve is set for ECDSA: the scheme only goes with that curve.
	curve elliptic.Curve
	rsa   bool
}

var schemes = []scheme{
	{id: ECDSAP256SHA256, hash: crypto.SHA256, curve: elliptic.P256()},
	{id: ECDSAP384SHA384, hash: crypto.SHA384, curve: elliptic.P384()},
	{id: ECDSAP521SHA512, hash: crypto.SHA512, curve: elliptic.P521()},
	{id: Ed25519Scheme},
	{id: RSAPSSSHA256, hash: crypto.SHA256, rsa: true},
	{id: RSAPSSSHA384, hash: crypto.SHA384, rsa: true},
	{id: RSAPSSSHA512, hash: crypto.SHA512, rsa: true},
}

func lookupScheme(id uint16) (scheme, bool) {
	for _, s := range schemes {
		if s.id == id {
			return s, true
		}
	}
	return scheme{}, false
}

// usable reports whether the scheme can be made with a key.
func (s scheme) usable(pub crypto.PublicKey) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return s.curve != nil && k.Curve == s.curve
	case ed25519.PublicKey:
		return s.id == Ed25519Scheme
	case *rsa.PublicKey:
		return s.rsa
	}
	return false
}

// ChooseSignatureScheme returns the first scheme in the client's list that
// the key can sign with. The client's order is its preference.
func ChooseSignatureScheme(pub crypto.PublicKey, offered []uint16) (uint16, error) {
	for _, id := range offered {
		if s, ok := lookupScheme(id); ok && s.usable(pub) {
			return id, nil
		}
	}
	return 0, errors.New("tls13: the client accepts no signature scheme this key can make")
}

const (
	serverContext = "TLS 1.3, server CertificateVerify"
	clientContext = "TLS 1.3, client CertificateVerify"
)

// SignedContent is what a CertificateVerify signs (RFC 8446, section 4.4.3):
// 64 spaces, a context string that says whose signature this is, a zero
// byte, and the hash of the handshake so far. The spaces and the string keep
// a signature made for TLS 1.3 from being valid in any other protocol, or for
// the other side.
func SignedContent(server bool, transcriptHash []byte) []byte {
	context := clientContext
	if server {
		context = serverContext
	}
	var b bytes.Buffer
	b.Write(bytes.Repeat([]byte{0x20}, 64))
	b.WriteString(context)
	b.WriteByte(0)
	b.Write(transcriptHash)
	return b.Bytes()
}

func digest(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(data)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	}
	panic("tls13: no digest for the hash")
}

// Sign signs content with key under the scheme. ECDSA signatures are DER, as
// TLS carries them; RSA-PSS uses a salt as long as the hash.
func Sign(r io.Reader, key crypto.Signer, id uint16, content []byte) ([]byte, error) {
	s, ok := lookupScheme(id)
	if !ok {
		return nil, fmt.Errorf("tls13: no signing for %s", handshake.SignatureSchemeName(id))
	}
	if !s.usable(key.Public()) {
		return nil, fmt.Errorf("tls13: a %T cannot sign with %s", key.Public(), handshake.SignatureSchemeName(id))
	}
	if r == nil {
		r = rand.Reader
	}
	switch {
	case s.id == Ed25519Scheme:
		return key.Sign(r, content, crypto.Hash(0))
	case s.rsa:
		return key.Sign(r, digest(s.hash, content), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: s.hash})
	default:
		return key.Sign(r, digest(s.hash, content), s.hash)
	}
}

// Verify checks a signature of content against a public key under the
// scheme.
func Verify(pub crypto.PublicKey, id uint16, content, sig []byte) error {
	s, ok := lookupScheme(id)
	if !ok {
		return fmt.Errorf("tls13: no verification for %s", handshake.SignatureSchemeName(id))
	}
	if !s.usable(pub) {
		return fmt.Errorf("tls13: a %T key cannot make %s signatures", pub, handshake.SignatureSchemeName(id))
	}
	bad := errors.New("tls13: bad signature")
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, content, sig) {
			return bad
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest(s.hash, content), sig) {
			return bad
		}
	case *rsa.PublicKey:
		if rsa.VerifyPSS(k, s.hash, digest(s.hash, content), sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return bad
		}
	}
	return nil
}
