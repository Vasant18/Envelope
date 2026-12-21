// Package handshake encodes and decodes TLS handshake messages. It works on
// message bodies; the record package frames them.
package handshake

import (
	"fmt"

	"github.com/Vasant18/Envelope/record"
)

// reader walks a byte slice. Every method reports whether it had enough
// bytes; none panics on short input.
type reader struct{ b []byte }

func (r *reader) len() int { return len(r.b) }

func (r *reader) take(n int) ([]byte, bool) {
	if n < 0 || len(r.b) < n {
		return nil, false
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out, true
}

func (r *reader) u8() (uint8, bool) {
	b, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *reader) u16() (uint16, bool) {
	b, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return uint16(b[0])<<8 | uint16(b[1]), true
}

func (r *reader) u32() (uint32, bool) {
	b, ok := r.take(4)
	if !ok {
		return 0, false
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

// vec8 and vec16 read a vector with a 1- or 2-byte length prefix.
func (r *reader) vec8() ([]byte, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	return r.take(int(n))
}

func (r *reader) vec16() ([]byte, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	return r.take(int(n))
}

// decodeError is a malformed message: the alert is decode_error.
func decodeError(format string, args ...any) error {
	return &record.Error{Alert: record.DecodeError, Reason: fmt.Sprintf(format, args...)}
}

// illegalParameter is a well-formed message that breaks a rule.
func illegalParameter(format string, args ...any) error {
	return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf(format, args...)}
}

// builder assembles a message; length-prefixed vectors are built with a
// placeholder that is filled in when the vector ends. A vector too long for
// its prefix sets err, which the caller returns.
type builder struct {
	b   []byte
	err error
}

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = append(w.b, byte(v>>8), byte(v)) }
func (w *builder) u32(v uint32) { w.b = append(w.b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }
func (w *builder) raw(p []byte) { w.b = append(w.b, p...) }

func (w *builder) fail(format string, args ...any) {
	if w.err == nil {
		w.err = fmt.Errorf(format, args...)
	}
}

func (w *builder) vec8(f func()) {
	at := len(w.b)
	w.b = append(w.b, 0)
	f()
	n := len(w.b) - at - 1
	if n > 0xff {
		w.fail("handshake: vector of %d bytes does not fit a 1-byte length", n)
	}
	w.b[at] = byte(n)
}

func (w *builder) vec16(f func()) {
	at := len(w.b)
	w.b = append(w.b, 0, 0)
	f()
	n := len(w.b) - at - 2
	if n > 0xffff {
		w.fail("handshake: vector of %d bytes does not fit a 2-byte length", n)
	}
	w.b[at], w.b[at+1] = byte(n>>8), byte(n)
}
