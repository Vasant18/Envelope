package tls13

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// A session ticket (RFC 8446, section 4.6.1) is the server's side of a
// resumable session, sealed so that only the server can read it and handed to
// the client to keep. The server holds no per-session state: when the client
// comes back and presents the ticket, the server opens it and has what it
// needs. That is what makes resumption cheap for a server with many clients.

// sessionState is what a ticket holds.
type sessionState struct {
	Suite      uint16
	PSK        []byte // this ticket's pre-shared key
	Created    time.Time
	AgeAdd     uint32
	ServerName string
	ALPN       string
	PeerCerts  [][]byte // the certificates of a client that authenticated, DER
}

const stateVersion = 1

func (s *sessionState) marshal() []byte {
	b := []byte{stateVersion}
	b = binary.BigEndian.AppendUint16(b, s.Suite)
	b = binary.BigEndian.AppendUint64(b, uint64(s.Created.Unix()))
	b = binary.BigEndian.AppendUint32(b, s.AgeAdd)
	b = append(b, byte(len(s.PSK)))
	b = append(b, s.PSK...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.ServerName)))
	b = append(b, s.ServerName...)
	b = append(b, byte(len(s.ALPN)))
	b = append(b, s.ALPN...)
	b = append(b, byte(len(s.PeerCerts)))
	for _, c := range s.PeerCerts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(c)))
		b = append(b, c...)
	}
	return b
}

var errBadState = errors.New("tls13: a session ticket with malformed contents")

// parseSessionState reads what marshal wrote, strictly: any length that does
// not fit, and any byte left over, is an error.
func parseSessionState(b []byte) (*sessionState, error) {
	r := &stateReader{b: b}
	if v, ok := r.u8(); !ok || v != stateVersion {
		return nil, errBadState
	}
	s := &sessionState{}
	suite, ok1 := r.u16()
	created, ok2 := r.u64()
	ageAdd, ok3 := r.u32()
	pskLen, ok4 := r.u8()
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, errBadState
	}
	s.Suite, s.Created, s.AgeAdd = suite, time.Unix(int64(created), 0), ageAdd
	var ok bool
	if s.PSK, ok = r.take(int(pskLen)); !ok || len(s.PSK) == 0 {
		return nil, errBadState
	}
	nameLen, ok := r.u16()
	if !ok {
		return nil, errBadState
	}
	name, ok := r.take(int(nameLen))
	if !ok {
		return nil, errBadState
	}
	s.ServerName = string(name)
	alpnLen, ok := r.u8()
	if !ok {
		return nil, errBadState
	}
	alpn, ok := r.take(int(alpnLen))
	if !ok {
		return nil, errBadState
	}
	s.ALPN = string(alpn)
	n, ok := r.u8()
	if !ok {
		return nil, errBadState
	}
	for i := 0; i < int(n); i++ {
		l, ok := r.u32()
		if !ok {
			return nil, errBadState
		}
		c, ok := r.take(int(l))
		if !ok {
			return nil, errBadState
		}
		s.PeerCerts = append(s.PeerCerts, c)
	}
	if len(r.b) != 0 {
		return nil, errBadState
	}
	return s, nil
}

type stateReader struct{ b []byte }

func (r *stateReader) take(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	out := append([]byte(nil), r.b[:n]...)
	r.b = r.b[n:]
	return out, true
}

func (r *stateReader) u8() (uint8, bool) {
	b, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *stateReader) u16() (uint16, bool) {
	b, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

func (r *stateReader) u32() (uint32, bool) {
	b, ok := r.take(4)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

func (r *stateReader) u64() (uint64, bool) {
	b, ok := r.take(8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

// TicketKey is a key tickets are sealed under. A server holds a list: the first
// seals new tickets, every one opens old ones, so a key can be replaced without
// losing the sessions sealed under the one before.
type TicketKey [32]byte

// NewTicketKey makes a random ticket key.
func NewTicketKey() (TicketKey, error) {
	var k TicketKey
	_, err := io.ReadFull(rand.Reader, k[:])
	return k, err
}

// A ticket is: version (1), the first 8 bytes of SHA-256 of the key (which key
// sealed it), a 12-byte nonce, and the AES-256-GCM ciphertext of the state with
// the first nine bytes as additional data.
const (
	ticketVersion = 1
	keyNameLen    = 8
)

func keyName(k TicketKey) []byte {
	sum := sha256.Sum256(k[:])
	return sum[:keyNameLen]
}

func gcmFor(k TicketKey) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealTicket seals a state under the first key.
func sealTicket(keys []TicketKey, s *sessionState) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("tls13: no ticket key")
	}
	aead, err := gcmFor(keys[0])
	if err != nil {
		return nil, err
	}
	header := append([]byte{ticketVersion}, keyName(keys[0])...)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte(nil), header...), nonce...)
	return aead.Seal(out, nonce, s.marshal(), header), nil
}

// openTicket opens a ticket with whichever key sealed it. A ticket that is not
// one of ours, was changed, or is sealed under a key no longer held is not an
// error: the client is simply not resuming.
func openTicket(keys []TicketKey, ticket []byte) (*sessionState, bool) {
	if len(ticket) < 1+keyNameLen+12+16 || ticket[0] != ticketVersion {
		return nil, false
	}
	header, rest := ticket[:1+keyNameLen], ticket[1+keyNameLen:]
	for _, k := range keys {
		if string(keyName(k)) != string(header[1:]) {
			continue
		}
		aead, err := gcmFor(k)
		if err != nil {
			return nil, false
		}
		plain, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], header)
		if err != nil {
			return nil, false
		}
		s, err := parseSessionState(plain)
		if err != nil {
			return nil, false
		}
		return s, true
	}
	return nil, false
}
