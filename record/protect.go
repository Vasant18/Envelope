package record

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// ErrKeyUpdateRequired is returned when a key has protected as many records
// as it safely may: the sender must move to a new key before sending more.
var ErrKeyUpdateRequired = errors.New("record: the traffic key has reached its record limit")

// Protector protects the records of one direction under one traffic key:
// it seals outgoing records, or opens incoming ones, counting them, since the
// count is part of every record's nonce.
//
// Once a record fails to open, the connection must be closed: the count no
// longer matches the peer's.
type Protector struct {
	aead  cipher.AEAD
	iv    [12]byte
	seq   uint64
	limit uint64

	// Scratch for the nonce and the associated data of the record being
	// protected: arrays on the stack that are passed to an interface method
	// escape to the heap, one small allocation for each record. A protector is
	// used by one goroutine at a time, so these are safe to share.
	nonceBuf [12]byte
	adBuf    [HeaderLen]byte
}

// NewProtector returns a Protector for a traffic key's AEAD and 12-byte IV.
// limit is the number of records the key may protect, or 0 for no limit
// beyond the 64-bit count.
func NewProtector(a cipher.AEAD, iv []byte, limit uint64) (*Protector, error) {
	if a.NonceSize() != len(iv) || len(iv) != 12 {
		return nil, fmt.Errorf("record: an IV of %d bytes for a nonce of %d", len(iv), a.NonceSize())
	}
	p := &Protector{aead: a, limit: limit}
	copy(p.iv[:], iv)
	return p, nil
}

// Seq is the number of records protected so far.
func (p *Protector) Seq() uint64 { return p.seq }

// Limit is the number of records this key may protect, or 0 for no limit
// beyond the 64-bit count.
func (p *Protector) Limit() uint64 { return p.limit }

// nonce is the 64-bit record count, as 8 bytes padded on the left with zeros
// to the length of the IV, XORed with the IV. Two records of one key never
// share a nonce because no two have the same count.
func (p *Protector) nonce() []byte {
	n := p.nonceBuf[:]
	copy(n, p.iv[:])
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], p.seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= seq[i]
	}
	return n
}

// MaxPadding is the most padding a record with content of n bytes may carry.
func (p *Protector) MaxPadding(n int) int {
	return max(0, MaxCiphertext-p.aead.Overhead()-1-n)
}

// Seal builds the protected record for content of one type. The content,
// its real type and any padding are encrypted together, and the record
// goes out with the outer type application_data. padding is the number of
// zero bytes to add after the type, which hides the true length.
func (p *Protector) Seal(typ ContentType, content []byte, padding int) (Record, error) {
	wire, err := p.SealAppend(nil, typ, content, padding)
	if err != nil {
		return Record{}, err
	}
	return Record{Type: ApplicationData, Version: VersionTLS12, Fragment: wire[HeaderLen:]}, nil
}

// SealAppend is Seal that appends the record as it goes on the wire, header
// included, to dst, and returns the longer slice. The content is copied once into
// the space the record will occupy and encrypted where it lies, so with a dst that
// has room (a writer's buffer, reused) nothing is allocated.
func (p *Protector) SealAppend(dst []byte, typ ContentType, content []byte, padding int) ([]byte, error) {
	if !typ.Valid() {
		return dst, fmt.Errorf("record: cannot protect content type %d", uint8(typ))
	}
	if len(content) > MaxPlaintext {
		return dst, fmt.Errorf("record: content of %d bytes, at most %d", len(content), MaxPlaintext)
	}
	if padding < 0 || padding > p.MaxPadding(len(content)) {
		return dst, fmt.Errorf("record: padding of %d bytes does not fit", padding)
	}
	if p.seq == ^uint64(0) || (p.limit > 0 && p.seq >= p.limit) {
		return dst, ErrKeyUpdateRequired
	}

	overhead := p.aead.Overhead()
	innerLen := len(content) + 1 + padding
	start := len(dst)
	dst = slices.Grow(dst, HeaderLen+innerLen+overhead)[:start+HeaderLen+innerLen]
	header := dst[start : start+HeaderLen]
	putHeader(header, ApplicationData, VersionTLS12, innerLen+overhead)
	inner := dst[start+HeaderLen:]
	copy(inner, content)
	inner[len(content)] = byte(typ)
	clear(inner[len(content)+1:])

	sealed := p.aead.Seal(inner[:0], p.nonce(), inner, header)
	p.seq++
	return dst[:start+HeaderLen+len(sealed)], nil
}

// Open decrypts a record and returns the real content type and the content,
// with the padding removed. The record is left as it was. Faults are *Error with
// the alert to send: a record that is not application_data after the keys changed,
// one that does not authenticate (changed, out of order, from another key, or too
// short to hold a tag), one with nothing but padding, a content type that is not
// allowed under protection, or content over the limit.
func (p *Protector) Open(rec Record) (ContentType, []byte, error) {
	return p.open(rec, false)
}

// OpenInPlace is Open that decrypts into the record's own fragment, which it
// overwrites: the content returned lies in the space the ciphertext was in. For a
// caller that owns the record and will not use the ciphertext again.
func (p *Protector) OpenInPlace(rec Record) (ContentType, []byte, error) {
	return p.open(rec, true)
}

func (p *Protector) open(rec Record, inPlace bool) (ContentType, []byte, error) {
	if rec.Type != ApplicationData {
		return 0, nil, &Error{UnexpectedMessage, fmt.Sprintf("%s record where a protected one was due", rec.Type)}
	}
	if len(rec.Fragment) > MaxCiphertext {
		return 0, nil, &Error{RecordOverflow, fmt.Sprintf("protected record of %d bytes exceeds the limit of %d", len(rec.Fragment), MaxCiphertext)}
	}
	if len(rec.Fragment) < p.aead.Overhead()+1 {
		return 0, nil, &Error{BadRecordMAC, "protected record too short to hold a tag and a type"}
	}
	putHeader(p.adBuf[:], ApplicationData, rec.Version, len(rec.Fragment))
	var out []byte
	if inPlace {
		out = rec.Fragment[:0]
	}
	inner, err := p.aead.Open(out, p.nonce(), rec.Fragment, p.adBuf[:])
	if err != nil {
		return 0, nil, &Error{BadRecordMAC, "record does not authenticate"}
	}
	p.seq++

	// The real type is the last byte that is not zero; what follows is padding.
	i := len(inner) - 1
	for i >= 0 && inner[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, &Error{UnexpectedMessage, "protected record holds only padding"}
	}
	typ := ContentType(inner[i])
	content := inner[:i]
	switch {
	case !typ.Valid():
		return 0, nil, &Error{UnexpectedMessage, fmt.Sprintf("unknown inner content type %d", uint8(typ))}
	case typ == ChangeCipherSpec:
		return 0, nil, &Error{UnexpectedMessage, "change_cipher_spec inside a protected record"}
	case len(content) > MaxPlaintext:
		return 0, nil, &Error{RecordOverflow, fmt.Sprintf("content of %d bytes exceeds %d", len(content), MaxPlaintext)}
	}
	return typ, content, nil
}

// RecordReader is a source of records: a *Reader of plaintext records, or a
// ProtectedReader of records opened under a key.
type RecordReader interface {
	Read() (Record, error)
}

// ProtectedReader reads protected records and returns them opened: the Type of
// each record it returns is the real, inner type.
type ProtectedReader struct {
	rd *Reader
	p  *Protector

	// AllowCompatCCS makes the reader drop a plaintext one-byte
	// change_cipher_spec record, which a peer may send for compatibility
	// until it has finished its handshake.
	AllowCompatCCS bool

	ccs int // dummy change_cipher_spec records dropped so far
}

// MaxCompatCCS is how many dummy change_cipher_spec records a reader drops
// before it gives up on the peer. A peer in compatibility mode sends one; an
// endless stream of them costs the reader time and tells it nothing.
const MaxCompatCCS = 5

func NewProtectedReader(rd *Reader, p *Protector) *ProtectedReader {
	return &ProtectedReader{rd: rd, p: p}
}

func (r *ProtectedReader) Read() (Record, error) {
	for {
		rec, err := r.rd.Read()
		if err != nil {
			return Record{}, err
		}
		if rec.Type == ChangeCipherSpec && r.AllowCompatCCS && len(rec.Fragment) == 1 && rec.Fragment[0] == 1 {
			if r.ccs++; r.ccs > MaxCompatCCS {
				return Record{}, &Error{UnexpectedMessage, "too many change_cipher_spec records"}
			}
			continue
		}
		typ, content, err := r.p.OpenInPlace(rec)
		if err != nil {
			return Record{}, err
		}
		return Record{Type: typ, Version: VersionTLS12, Fragment: content}, nil
	}
}

var (
	_ RecordReader = (*Reader)(nil)
	_ RecordReader = (*ProtectedReader)(nil)
)
