package lab

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Party is one end of the lab handshake, holding a fresh X25519 key: the
// same kind of key a TLS 1.3 key_share carries.
type Party struct {
	Name string
	key  *ecdh.PrivateKey
}

func NewParty(name string) (*Party, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Party{Name: name, key: k}, nil
}

// Share is the 32-byte public share sent on the wire.
func (p *Party) Share() []byte { return p.key.PublicKey().Bytes() }

func (p *Party) Secret(peerShare []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerShare)
	if err != nil {
		return nil, err
	}
	return p.key.ECDH(pub)
}

// The signed bytes follow TLS 1.3's CertificateVerify layout: 64 spaces, a
// context string, a zero byte, then a hash of what was exchanged.
const signContext = "envelope lab, server key share"

func signedMessage(clientShare, serverShare []byte) []byte {
	h := sha256.New()
	h.Write(clientShare)
	h.Write(serverShare)
	msg := bytes.Repeat([]byte{0x20}, 64)
	msg = append(msg, signContext...)
	msg = append(msg, 0)
	return h.Sum(msg)
}

// SignShares is the server proving that it, the holder of id, chose
// serverShare in answer to clientShare.
func SignShares(id ed25519.PrivateKey, clientShare, serverShare []byte) []byte {
	return ed25519.Sign(id, signedMessage(clientShare, serverShare))
}

var ErrBadSignature = errors.New("lab: server signature does not verify")

func VerifyShares(id ed25519.PublicKey, clientShare, serverShare, sig []byte) error {
	if !ed25519.Verify(id, signedMessage(clientShare, serverShare), sig) {
		return ErrBadSignature
	}
	return nil
}

// MITMResult is what each side ends up with after Mallory sits in the middle
// of an unauthenticated exchange.
type MITMResult struct {
	AliceSecret  []byte
	BobSecret    []byte
	MalloryAlice []byte // Mallory's secret with Alice
	MalloryBob   []byte // Mallory's secret with Bob
	Stolen       []byte // Alice's message as Mallory read it
	Delivered    []byte // the message Bob decrypted
}

// UnauthenticatedMITM runs plain DH with Mallory swapping both shares.
// Alice and Bob each share a key with Mallory, not with each other, and
// nothing they can see tells them so.
func UnauthenticatedMITM(message []byte) (*MITMResult, error) {
	alice, err := NewParty("alice")
	if err != nil {
		return nil, err
	}
	bob, err := NewParty("bob")
	if err != nil {
		return nil, err
	}
	toAlice, err := NewParty("mallory-as-bob")
	if err != nil {
		return nil, err
	}
	toBob, err := NewParty("mallory-as-alice")
	if err != nil {
		return nil, err
	}

	r := &MITMResult{}
	if r.AliceSecret, err = alice.Secret(toAlice.Share()); err != nil {
		return nil, err
	}
	if r.BobSecret, err = bob.Secret(toBob.Share()); err != nil {
		return nil, err
	}
	if r.MalloryAlice, err = toAlice.Secret(alice.Share()); err != nil {
		return nil, err
	}
	if r.MalloryBob, err = toBob.Secret(bob.Share()); err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	sealed, err := Seal(KeyFromSecret(r.AliceSecret), nonce, message, nil)
	if err != nil {
		return nil, err
	}
	if r.Stolen, err = Open(KeyFromSecret(r.MalloryAlice), nonce, sealed, nil); err != nil {
		return nil, err
	}
	resealed, err := Seal(KeyFromSecret(r.MalloryBob), nonce, r.Stolen, nil)
	if err != nil {
		return nil, err
	}
	if r.Delivered, err = Open(KeyFromSecret(r.BobSecret), nonce, resealed, nil); err != nil {
		return nil, err
	}
	return r, nil
}

// AuthenticatedMITM repeats the attack when Bob signs the shares and Alice
// already knows Bob's identity key (in TLS, from his certificate). It
// returns what Alice sees for Mallory's two options: forward Bob's real
// signature, or sign with her own key.
func AuthenticatedMITM() (forwarded, ownKey error, err error) {
	bobPub, bobID, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	_, malloryID, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	alice, err := NewParty("alice")
	if err != nil {
		return nil, nil, err
	}
	bob, err := NewParty("bob")
	if err != nil {
		return nil, nil, err
	}
	mallory, err := NewParty("mallory")
	if err != nil {
		return nil, nil, err
	}

	bobSig := SignShares(bobID, mallory.Share(), bob.Share())
	forwarded = VerifyShares(bobPub, alice.Share(), mallory.Share(), bobSig)

	mallorySig := SignShares(malloryID, alice.Share(), mallory.Share())
	ownKey = VerifyShares(bobPub, alice.Share(), mallory.Share(), mallorySig)
	return forwarded, ownKey, nil
}
