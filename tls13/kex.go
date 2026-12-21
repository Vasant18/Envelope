package tls13

import (
	"crypto/mlkem"
	"fmt"
	"io"

	"github.com/Vasant18/Envelope/handshake"
)

// A key exchange group does two things, one for each side. The client makes a
// key share and, once it has the server's, turns the two into a secret. The
// server takes a client's share and returns its own share and the same secret.
// For an elliptic curve both are a Diffie-Hellman exchange. For a hybrid group
// they are two exchanges side by side, a curve and ML-KEM-768, and the secret is
// the two secrets joined, so it stays secret unless an attacker breaks both.

const (
	mlkemKeyLen        = 1184 // an ML-KEM-768 encapsulation key
	mlkemCiphertextLen = 1088 // an ML-KEM-768 ciphertext
)

// hybrid describes a group that pairs a curve with ML-KEM-768. The order of
// the two halves differs, as the specification has it: the ML-KEM half comes
// first with X25519, the curve first with P-256. The order is the same in the
// client's share, the server's share and the secret.
type hybrid struct {
	curve      uint16 // the plain group of the curve half
	curveLen   int    // bytes of a curve public key
	curveFirst bool
}

var hybrids = map[uint16]hybrid{
	handshake.GroupX25519MLKEM768:    {handshake.GroupX25519, 32, false},
	handshake.GroupSecp256r1MLKEM768: {handshake.GroupSecp256r1, 65, true},
}

// Supports reports whether the group can be negotiated.
func Supports(group uint16) bool {
	if _, ok := curves[group]; ok {
		return true
	}
	_, ok := hybrids[group]
	return ok
}

// IsHybrid says whether a group is one of the post-quantum hybrids.
func IsHybrid(group uint16) bool {
	_, ok := hybrids[group]
	return ok
}

func (h hybrid) join(curve, kem []byte) []byte {
	if h.curveFirst {
		return append(append([]byte(nil), curve...), kem...)
	}
	return append(append([]byte(nil), kem...), curve...)
}

// split cuts b into its curve and ML-KEM halves, given the ML-KEM half's length.
func (h hybrid) split(b []byte, kemLen int) (curve, kem []byte) {
	if h.curveFirst {
		return b[:len(b)-kemLen], b[len(b)-kemLen:]
	}
	return b[kemLen:], b[:kemLen]
}

// newClientShare makes the client's key share for a group, and the function
// that completes the exchange from the server's share.
func newClientShare(group uint16, r io.Reader) (share []byte, finish func(serverShare []byte) ([]byte, error), err error) {
	h, isHybrid := hybrids[group]
	if !isHybrid {
		priv, err := generate(group, r)
		if err != nil {
			return nil, nil, err
		}
		return priv.PublicKey().Bytes(), func(serverShare []byte) ([]byte, error) {
			return agree(group, priv, serverShare)
		}, nil
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	priv, err := generate(h.curve, r)
	if err != nil {
		return nil, nil, err
	}
	share = h.join(priv.PublicKey().Bytes(), dk.EncapsulationKey().Bytes())
	finish = func(serverShare []byte) ([]byte, error) {
		if len(serverShare) != h.curveLen+mlkemCiphertextLen {
			return nil, shareError(group, fmt.Errorf("a server share of %d bytes, want %d", len(serverShare), h.curveLen+mlkemCiphertextLen))
		}
		curvePub, ct := h.split(serverShare, mlkemCiphertextLen)
		kemSecret, err := dk.Decapsulate(ct)
		if err != nil {
			return nil, shareError(group, err)
		}
		curveSecret, err := agree(h.curve, priv, curvePub)
		if err != nil {
			return nil, err
		}
		return h.join(curveSecret, kemSecret), nil
	}
	return share, finish, nil
}

// newServerShare takes the client's share and returns the server's share and
// the shared secret. A share that is not valid, or of small order, is refused.
func newServerShare(group uint16, clientShare []byte, r io.Reader) (share, secret []byte, err error) {
	h, isHybrid := hybrids[group]
	if !isHybrid {
		priv, err := generate(group, r)
		if err != nil {
			return nil, nil, err
		}
		secret, err := agree(group, priv, clientShare)
		if err != nil {
			return nil, nil, err
		}
		return priv.PublicKey().Bytes(), secret, nil
	}

	if len(clientShare) != h.curveLen+mlkemKeyLen {
		return nil, nil, shareError(group, fmt.Errorf("a client share of %d bytes, want %d", len(clientShare), h.curveLen+mlkemKeyLen))
	}
	curvePub, kemKey := h.split(clientShare, mlkemKeyLen)
	ek, err := mlkem.NewEncapsulationKey768(kemKey)
	if err != nil {
		return nil, nil, shareError(group, err)
	}
	kemSecret, ct := ek.Encapsulate()
	priv, err := generate(h.curve, r)
	if err != nil {
		return nil, nil, err
	}
	curveSecret, err := agree(h.curve, priv, curvePub)
	if err != nil {
		return nil, nil, err
	}
	return h.join(priv.PublicKey().Bytes(), ct), h.join(curveSecret, kemSecret), nil
}
