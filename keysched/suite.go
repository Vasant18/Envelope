package keysched

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding"
	"hash"
)

// IVLen is the length of the IV of every TLS 1.3 AEAD.
const IVLen = 12

// Suite is what the key schedule needs of a cipher suite: the hash that runs
// it and the length of the AEAD key it makes.
type Suite struct {
	ID     uint16
	Name   string
	Hash   func() hash.Hash
	KeyLen int
}

// HashLen is the length of the hash output, which is the length of every
// secret in the schedule.
func (s Suite) HashLen() int { return s.Hash().Size() }

var (
	AES128GCMSHA256        = Suite{0x1301, "TLS_AES_128_GCM_SHA256", sha256.New, 16}
	AES256GCMSHA384        = Suite{0x1302, "TLS_AES_256_GCM_SHA384", sha512.New384, 32}
	CHACHA20POLY1305SHA256 = Suite{0x1303, "TLS_CHACHA20_POLY1305_SHA256", sha256.New, 32}
)

// SuiteByID returns the suite with that cipher suite number.
func SuiteByID(id uint16) (Suite, bool) {
	for _, s := range []Suite{AES128GCMSHA256, AES256GCMSHA384, CHACHA20POLY1305SHA256} {
		if s.ID == id {
			return s, true
		}
	}
	return Suite{}, false
}

// Transcript is the running hash of the handshake messages, each as sent,
// header included. Every secret from the key exchange on is tied to what has
// been said so far, so an attacker who changes any earlier message changes
// every key after it.
type Transcript struct {
	h     hash.Hash
	suite Suite
}

func NewTranscript(s Suite) *Transcript { return &Transcript{h: s.Hash(), suite: s} }

// Add appends a handshake message.
func (t *Transcript) Add(message []byte) { t.h.Write(message) }

// Sum is the hash of everything added so far. It does not end the transcript.
func (t *Transcript) Sum() []byte { return t.h.Sum(nil) }

// Size is the length of the hash the transcript uses.
func (t *Transcript) Size() int { return t.h.Size() }

// Clone is a copy of the transcript that goes its own way: a binder is the
// hash of the transcript so far plus a ClientHello that is not yet complete,
// which must not become part of the transcript itself.
func (t *Transcript) Clone() *Transcript {
	state, err := t.h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		panic("keysched: a hash that cannot save its state: " + err.Error())
	}
	h := t.suite.Hash()
	if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); err != nil {
		panic("keysched: a hash that cannot restore its state: " + err.Error())
	}
	return &Transcript{h: h, suite: t.suite}
}

// ReplaceWithMessageHash is what a HelloRetryRequest does to the transcript
// (RFC 8446, section 4.4.1): the first ClientHello, added so far, is replaced
// by a synthetic message_hash message that holds its hash, and the transcript
// goes on from there with the HelloRetryRequest and the second ClientHello.
func (t *Transcript) ReplaceWithMessageHash() {
	sum := t.h.Sum(nil)
	t.h.Reset()
	t.h.Write([]byte{254, 0, 0, byte(len(sum))})
	t.h.Write(sum)
}

// EmptyHash is the hash of no messages, which "derived" secrets use.
func EmptyHash(s Suite) []byte { return s.Hash().Sum(nil) }
