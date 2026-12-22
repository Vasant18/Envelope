// Package record is the TLS record layer: the 5-byte frame every TLS byte
// travels in. It cuts a byte stream into records, checks each header before
// reading the body, and fragments outgoing data. Under a traffic key it also
// protects records: sealing each into an encrypted application_data record
// that hides its real type and length, and opening the ones it receives.
package record

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ContentType says what a record's fragment is. On the wire it is the first
// byte of every record.
type ContentType uint8

const (
	ChangeCipherSpec ContentType = 20
	Alert            ContentType = 21
	Handshake        ContentType = 22
	ApplicationData  ContentType = 23
)

func (t ContentType) String() string {
	switch t {
	case ChangeCipherSpec:
		return "change_cipher_spec"
	case Alert:
		return "alert"
	case Handshake:
		return "handshake"
	case ApplicationData:
		return "application_data"
	}
	return fmt.Sprintf("content_type(%d)", uint8(t))
}

// Valid reports whether t is one of the four types TLS 1.3 defines.
func (t ContentType) Valid() bool {
	return t >= ChangeCipherSpec && t <= ApplicationData
}

const (
	// HeaderLen is type (1 byte) + legacy version (2) + length (2).
	HeaderLen = 5

	// MaxPlaintext is the most a plaintext record's fragment may hold.
	MaxPlaintext = 1 << 14

	// MaxCiphertext is the most a protected record's fragment may hold:
	// the plaintext, one byte of inner content type, padding, and a 16-byte
	// AEAD tag, with 256 bytes allowed in all.
	MaxCiphertext = MaxPlaintext + 256
)

// The legacy_record_version field. TLS 1.3 records carry 0x0303 (the TLS 1.2
// number); only the very first ClientHello may carry 0x0301. Receivers
// ignore everything but the major byte.
const (
	VersionTLS10 uint16 = 0x0301
	VersionTLS12 uint16 = 0x0303
)

// Record is one TLS record. Fragment is owned by the caller.
type Record struct {
	Type     ContentType
	Version  uint16
	Fragment []byte
}

// Marshal returns the record's bytes as they go on the wire.
func (r Record) Marshal() []byte {
	b := make([]byte, HeaderLen+len(r.Fragment))
	putHeader(b, r.Type, r.Version, len(r.Fragment))
	copy(b[HeaderLen:], r.Fragment)
	return b
}

func putHeader(b []byte, t ContentType, version uint16, n int) {
	b[0] = byte(t)
	binary.BigEndian.PutUint16(b[1:], version)
	binary.BigEndian.PutUint16(b[3:], uint16(n))
}

// ErrPlainHTTP is returned when the first bytes are an HTTP request line,
// the classic mistake of talking http:// to a TLS port. No alert is sent:
// the peer is not speaking TLS, and would not understand one.
var ErrPlainHTTP = errors.New("record: peer sent a plain HTTP request to a TLS port")

// ErrNotTLS is returned when the first bytes are not a TLS record at all.
var ErrNotTLS = errors.New("record: data does not start with a TLS record")

// Reader reads records from a byte stream.
type Reader struct {
	r     io.Reader
	first bool

	// The record being read, so that a read that fails part-way (a deadline
	// that passed, say) can be tried again where it stopped.
	hdr    [HeaderLen]byte
	hdrN   int    // bytes of the header read
	frag   []byte // the body, allocated once the header has been checked
	fragN  int    // bytes of the body read
	inBody bool
	typ    ContentType
	ver    uint16

	// Reuse makes the reader read every fragment into one buffer it keeps, so a
	// fragment it returns is good only until the next Read. A reader whose
	// caller copies what it needs before reading on (a connection) allocates
	// nothing per record that way; the default, a new slice per record, lets
	// callers hold on to records.
	Reuse bool
	spare []byte

	// Limit is the largest fragment accepted. Plaintext records may not
	// exceed MaxPlaintext; once records are protected the limit is
	// MaxCiphertext. A new Reader accepts the larger limit.
	Limit int
}

func NewReader(r io.Reader) *Reader {
	return &Reader{r: r, first: true, Limit: MaxCiphertext}
}

// Read returns the next record. It returns io.EOF only on a clean end
// between two records, and io.ErrUnexpectedEOF if the stream ends inside
// one. The header is checked before the body is read, so a bad length costs
// no memory. Header faults come back as *Error, carrying the alert to send.
//
// An error from the underlying reader that is not the end of the stream, a
// deadline for instance, leaves the reader where it was: calling Read again
// carries on with the same record.
func (rd *Reader) Read() (Record, error) {
	if !rd.inBody {
		for rd.hdrN < HeaderLen {
			n, err := rd.r.Read(rd.hdr[rd.hdrN:])
			rd.hdrN += n
			if rd.hdrN == HeaderLen {
				break
			}
			if err != nil {
				if err == io.EOF && rd.hdrN > 0 {
					err = io.ErrUnexpectedEOF
				}
				return Record{}, err
			}
		}
		hdr := rd.hdr
		rd.hdrN = 0
		first := rd.first
		rd.first = false

		typ := ContentType(hdr[0])
		version := binary.BigEndian.Uint16(hdr[1:])
		n := int(binary.BigEndian.Uint16(hdr[3:]))

		if first {
			if looksLikeHTTP(hdr[:]) {
				return Record{}, ErrPlainHTTP
			}
			if !typ.Valid() || hdr[1] != 3 {
				return Record{}, ErrNotTLS
			}
		}
		if !typ.Valid() {
			return Record{}, &Error{UnexpectedMessage, fmt.Sprintf("unknown content type %d", uint8(typ))}
		}
		if hdr[1] != 3 {
			return Record{}, &Error{ProtocolVersion, fmt.Sprintf("record version %#04x is not TLS", version)}
		}
		if n > rd.Limit {
			return Record{}, &Error{RecordOverflow, fmt.Sprintf("record of %d bytes exceeds the limit of %d", n, rd.Limit)}
		}
		rd.typ, rd.ver = typ, version
		if rd.Reuse {
			if cap(rd.spare) < n {
				rd.spare = make([]byte, n)
			}
			rd.frag = rd.spare[:n]
		} else {
			rd.frag = make([]byte, n)
		}
		rd.fragN, rd.inBody = 0, true
	}

	for rd.fragN < len(rd.frag) {
		n, err := rd.r.Read(rd.frag[rd.fragN:])
		rd.fragN += n
		if rd.fragN == len(rd.frag) {
			break
		}
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return Record{}, err
		}
	}
	rec := Record{Type: rd.typ, Version: rd.ver, Fragment: rd.frag}
	rd.frag, rd.fragN, rd.inBody = nil, 0, false
	return rec, nil
}

var httpMethods = []string{"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "CONN", "PATC", "TRAC"}

func looksLikeHTTP(hdr []byte) bool {
	for _, m := range httpMethods {
		if string(hdr[:4]) == m {
			return true
		}
	}
	return false
}

// Writer writes records to a byte stream. It is not safe for concurrent use.
type Writer struct {
	w   io.Writer
	buf []byte

	// Version goes in every record header. A client sets VersionTLS10 for
	// its first ClientHello and VersionTLS12 after; the default is
	// VersionTLS12.
	Version uint16

	// MaxFragment is the largest fragment written; longer data is split
	// into several records. The default is MaxPlaintext.
	MaxFragment int

	// PadBlock, when above zero and records are protected, pads each record
	// so that the encrypted content, its type byte and the padding together
	// fill a multiple of PadBlock bytes (as far as the record limit allows).
	// Padded records of different lengths look alike on the wire.
	PadBlock int

	prot *Protector
}

// Protect makes every later record protected under p: the fragment goes out
// encrypted, with the outer type application_data. Pass nil to go back to
// plaintext records.
func (wr *Writer) Protect(p *Protector) { wr.prot = p }

func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w, Version: VersionTLS12, MaxFragment: MaxPlaintext}
}

// Write sends p as records of type typ, splitting at MaxFragment, and
// returns how many bytes of p were sent. Each record goes out in a single
// call to the underlying writer, so a header is never alone in a packet.
// An empty p writes nothing: a zero-length plaintext record is never
// useful, and a handshake one is forbidden.
func (wr *Writer) Write(typ ContentType, p []byte) (int, error) {
	if !typ.Valid() {
		return 0, fmt.Errorf("record: cannot write content type %d", uint8(typ))
	}
	max := wr.MaxFragment
	if max <= 0 || max > MaxPlaintext {
		return 0, fmt.Errorf("record: MaxFragment %d outside 1..%d", max, MaxPlaintext)
	}
	sent := 0
	for len(p) > 0 {
		n := min(len(p), max)
		if wr.prot != nil {
			var err error
			if wr.buf, err = wr.prot.SealAppend(wr.buf[:0], typ, p[:n], wr.padding(n)); err != nil {
				return sent, err
			}
			if _, err := wr.w.Write(wr.buf); err != nil {
				return sent, err
			}
			sent += n
			p = p[n:]
			continue
		}
		need := HeaderLen + n
		if cap(wr.buf) < need {
			wr.buf = make([]byte, need)
		}
		b := wr.buf[:need]
		putHeader(b, typ, wr.Version, n)
		copy(b[HeaderLen:], p[:n])
		if _, err := wr.w.Write(b); err != nil {
			return sent, err
		}
		sent += n
		p = p[n:]
	}
	return sent, nil
}

// padding is the padding to add to protected content of n bytes.
func (wr *Writer) padding(n int) int {
	if wr.PadBlock <= 0 {
		return 0
	}
	pad := (wr.PadBlock - (n+1)%wr.PadBlock) % wr.PadBlock
	return min(pad, wr.prot.MaxPadding(n))
}
