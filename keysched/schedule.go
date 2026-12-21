package keysched

import (
	"crypto/hmac"
	"errors"
)

type stage int

const (
	stageEarly stage = iota
	stageHandshake
	stageMaster
)

// Schedule is the chain of secrets of RFC 8446, section 7.1. It moves in one
// direction, early, handshake, master, and each step mixes in new input:
//
//	PSK (or zeros)       -> Early Secret
//	(EC)DHE secret       -> Handshake Secret   -> handshake traffic secrets
//	nothing (zeros)      -> Master Secret      -> application traffic secrets
//
// Between stages the secret is run through a "derived" label first, so an
// earlier stage's secret cannot be recovered from a later one.
type Schedule struct {
	suite  Suite
	stage  stage
	secret []byte
}

// NewSchedule starts the chain with the pre-shared key, or nil when there
// is none (a handshake without resumption).
func NewSchedule(s Suite, psk []byte) *Schedule {
	if len(psk) == 0 {
		psk = make([]byte, s.HashLen())
	}
	return &Schedule{suite: s, stage: stageEarly, secret: Extract(s.Hash, nil, psk)}
}

func (s *Schedule) Suite() Suite { return s.suite }

// Secret is the secret of the stage the schedule has reached: the early,
// handshake or master secret. It is here so that tests can compare every
// intermediate value with a trace.
func (s *Schedule) Secret() []byte { return append([]byte(nil), s.secret...) }

// EarlySecret is the secret of the first stage.
func (s *Schedule) EarlySecret() []byte {
	if s.stage != stageEarly {
		return nil
	}
	return append([]byte(nil), s.secret...)
}

var errOrder = errors.New("keysched: the schedule was used out of order")

// DeriveSecret is Derive-Secret: HKDF-Expand-Label over the secret, with the
// transcript hash as the context, to one hash length.
func DeriveSecret(s Suite, secret []byte, label string, transcriptHash []byte) ([]byte, error) {
	return ExpandLabel(s.Hash, secret, label, transcriptHash, s.HashLen())
}

// advance moves to the next stage, mixing in input.
func (s *Schedule) advance(next stage, input []byte) error {
	derived, err := DeriveSecret(s.suite, s.secret, "derived", EmptyHash(s.suite))
	if err != nil {
		return err
	}
	if len(input) == 0 {
		input = make([]byte, s.suite.HashLen())
	}
	s.secret = Extract(s.suite.Hash, derived, input)
	s.stage = next
	return nil
}

// ExtractHandshake mixes in the key exchange's shared secret.
func (s *Schedule) ExtractHandshake(sharedSecret []byte) error {
	if s.stage != stageEarly {
		return errOrder
	}
	return s.advance(stageHandshake, sharedSecret)
}

// HandshakeTraffic returns the client and server handshake traffic secrets,
// bound to the transcript from the ClientHello through the ServerHello.
func (s *Schedule) HandshakeTraffic(transcriptHash []byte) (client, server []byte, err error) {
	if s.stage != stageHandshake {
		return nil, nil, errOrder
	}
	if client, err = DeriveSecret(s.suite, s.secret, "c hs traffic", transcriptHash); err != nil {
		return nil, nil, err
	}
	if server, err = DeriveSecret(s.suite, s.secret, "s hs traffic", transcriptHash); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

// ExtractMaster moves to the last stage. There is no new input: the master
// secret is made from the handshake secret alone.
func (s *Schedule) ExtractMaster() error {
	if s.stage != stageHandshake {
		return errOrder
	}
	return s.advance(stageMaster, nil)
}

// ApplicationTraffic returns the first application traffic secrets of each
// side, bound to the transcript from the ClientHello through the server's
// Finished.
func (s *Schedule) ApplicationTraffic(transcriptHash []byte) (client, server []byte, err error) {
	if s.stage != stageMaster {
		return nil, nil, errOrder
	}
	if client, err = DeriveSecret(s.suite, s.secret, "c ap traffic", transcriptHash); err != nil {
		return nil, nil, err
	}
	if server, err = DeriveSecret(s.suite, s.secret, "s ap traffic", transcriptHash); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

// ExporterMaster is the secret keying material exporters (RFC 5705, RFC 8446
// section 7.5) are derived from; same transcript as ApplicationTraffic.
func (s *Schedule) ExporterMaster(transcriptHash []byte) ([]byte, error) {
	if s.stage != stageMaster {
		return nil, errOrder
	}
	return DeriveSecret(s.suite, s.secret, "exp master", transcriptHash)
}

// ResumptionMaster is the secret session tickets are made from, bound to the
// transcript through the client's Finished.
func (s *Schedule) ResumptionMaster(transcriptHash []byte) ([]byte, error) {
	if s.stage != stageMaster {
		return nil, errOrder
	}
	return DeriveSecret(s.suite, s.secret, "res master", transcriptHash)
}

// TrafficKeys returns the AEAD key and IV for a traffic secret.
func TrafficKeys(s Suite, trafficSecret []byte) (key, iv []byte, err error) {
	if key, err = ExpandLabel(s.Hash, trafficSecret, "key", nil, s.KeyLen); err != nil {
		return nil, nil, err
	}
	if iv, err = ExpandLabel(s.Hash, trafficSecret, "iv", nil, IVLen); err != nil {
		return nil, nil, err
	}
	return key, iv, nil
}

// NextTrafficSecret is the secret a KeyUpdate moves to.
func NextTrafficSecret(s Suite, trafficSecret []byte) ([]byte, error) {
	return ExpandLabel(s.Hash, trafficSecret, "traffic upd", nil, s.HashLen())
}

// FinishedKey is the key a Finished message's MAC uses, made from a
// handshake traffic secret.
func FinishedKey(s Suite, baseKey []byte) ([]byte, error) {
	return ExpandLabel(s.Hash, baseKey, "finished", nil, s.HashLen())
}

// FinishedVerifyData is the content of a Finished message: an HMAC, under the
// finished key, of the transcript hash up to the message before it. A peer
// that gets the same value has the same keys and has seen the same handshake.
func FinishedVerifyData(s Suite, finishedKey, transcriptHash []byte) []byte {
	m := hmac.New(s.Hash, finishedKey)
	m.Write(transcriptHash)
	return m.Sum(nil)
}

// ResumptionPSK is the pre-shared key for one session ticket, from the
// resumption master secret and the ticket's nonce.
func ResumptionPSK(s Suite, resumptionMaster, ticketNonce []byte) ([]byte, error) {
	return ExpandLabel(s.Hash, resumptionMaster, "resumption", ticketNonce, s.HashLen())
}

// BinderKey is the key a resumption PSK binder is made with: the early secret
// of a schedule that starts from the PSK, put through Derive-Secret with the
// label "res binder" and an empty transcript.
func BinderKey(s Suite, psk []byte) ([]byte, error) {
	early := NewSchedule(s, psk).EarlySecret()
	return DeriveSecret(s, early, "res binder", EmptyHash(s))
}

// Binder is the MAC a client puts in a pre_shared_key extension to prove it
// holds the PSK: a Finished-style MAC, under the binder key, of the hash of
// the ClientHello up to (not including) the binder list.
func Binder(s Suite, binderKey, truncatedTranscriptHash []byte) ([]byte, error) {
	key, err := FinishedKey(s, binderKey)
	if err != nil {
		return nil, err
	}
	return FinishedVerifyData(s, key, truncatedTranscriptHash), nil
}
