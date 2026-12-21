// Package tls13 holds the TLS 1.3 handshake logic: choosing parameters,
// the key exchange, and the checks each side makes on the other's hello.
package tls13

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// Cipher suites. All three TLS 1.3 suites a client must be able to read are
// named; the key schedule decides which can be used.
const (
	TLSAES128GCMSHA256        uint16 = 0x1301
	TLSAES256GCMSHA384        uint16 = 0x1302
	TLSCHACHA20POLY1305SHA256 uint16 = 0x1303
)

// curves are the key exchange groups this code can do. The curves come from
// crypto/ecdh; the choice of group, and every check on shares, is here.
var curves = map[uint16]ecdh.Curve{
	handshake.GroupX25519:    ecdh.X25519(),
	handshake.GroupSecp256r1: ecdh.P256(),
}

// Supports reports whether the group can be negotiated.
func Supports(group uint16) bool {
	_, ok := curves[group]
	return ok
}

func contains[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// shareError is a peer's key share that cannot be used.
func shareError(group uint16, err error) error {
	return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("key share for %s: %v", handshake.GroupName(group), err)}
}

// agree computes the shared secret from our private key and the peer's share.
// A peer share that is not a valid point, or that is of small order so that
// the secret would be all zeros, is refused.
func agree(group uint16, priv *ecdh.PrivateKey, peerShare []byte) ([]byte, error) {
	curve, ok := curves[group]
	if !ok {
		return nil, fmt.Errorf("tls13: group %s is not implemented", handshake.GroupName(group))
	}
	peer, err := curve.NewPublicKey(peerShare)
	if err != nil {
		return nil, shareError(group, err)
	}
	secret, err := priv.ECDH(peer)
	if err != nil {
		return nil, shareError(group, err)
	}
	return secret, nil
}

// generate makes a key pair for the group, reading from r (crypto/rand if r
// is nil). An X25519 private key is 32 bytes read as they are, so a fixed
// reader gives a fixed key; the other curves draw a valid scalar.
func generate(group uint16, r io.Reader) (*ecdh.PrivateKey, error) {
	curve, ok := curves[group]
	if !ok {
		return nil, fmt.Errorf("tls13: group %s is not implemented", handshake.GroupName(group))
	}
	if r == nil {
		r = rand.Reader
	}
	if group == handshake.GroupX25519 {
		var seed [32]byte
		if _, err := io.ReadFull(r, seed[:]); err != nil {
			return nil, err
		}
		return curve.NewPrivateKey(seed[:])
	}
	return curve.GenerateKey(r)
}

// RetryRequiredError means the client supports a group the server does too
// but sent no key share for it. The answer is a HelloRetryRequest naming the
// group (and the cipher suite already chosen), and the client sends its
// ClientHello again with a share for it.
type RetryRequiredError struct {
	Group uint16
	Suite uint16
}

func (e *RetryRequiredError) Error() string {
	return fmt.Sprintf("tls13: no key share for %s, which needs a HelloRetryRequest", handshake.GroupName(e.Group))
}

// AlertFor is the alert to send for an error from this package.
func AlertFor(err error) record.AlertDescription {
	var re *record.Error
	if errors.As(err, &re) {
		return re.Alert
	}
	var ce *CertificateError
	if errors.As(err, &ce) {
		return ce.Alert
	}
	var retry *RetryRequiredError
	if errors.As(err, &retry) {
		return record.HandshakeFailure
	}
	return record.InternalError
}
