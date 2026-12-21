package record

import (
	"bytes"
	"errors"
	"testing"
)

func ccsRecords(n int) []byte {
	var b []byte
	for i := 0; i < n; i++ {
		b = append(b, Record{ChangeCipherSpec, VersionTLS12, []byte{1}}.Marshal()...)
	}
	return b
}

// A peer in compatibility mode sends one dummy change_cipher_spec. A peer
// that sends them without end is not in compatibility mode, and the reader
// must not spend its life dropping them.
func TestEndlessDummyChangeCipherSpecsAreRefused(t *testing.T) {
	finished := Message{Type: Finished, Body: make([]byte, 32)}.Marshal()

	t.Run("a message reader", func(t *testing.T) {
		wire := func(n int) []byte {
			return append(ccsRecords(n), Record{Handshake, VersionTLS12, finished}.Marshal()...)
		}
		mr := NewMessageReader(NewReader(bytes.NewReader(wire(MaxCompatCCS))))
		mr.AllowCompatCCS = true
		if m, err := mr.Next(); err != nil || m.Type != Finished {
			t.Fatalf("%d records are allowed: %v", MaxCompatCCS, err)
		}
		mr = NewMessageReader(NewReader(bytes.NewReader(wire(MaxCompatCCS + 1))))
		mr.AllowCompatCCS = true
		_, err := mr.Next()
		var re *Error
		if !errors.As(err, &re) || re.Alert != UnexpectedMessage {
			t.Errorf("%d records: %v", MaxCompatCCS+1, err)
		}
	})

	t.Run("a protected reader", func(t *testing.T) {
		send, recv := pair(t)
		var wire bytes.Buffer
		wr := NewWriter(&wire)
		wr.Protect(send)
		wr.Write(Handshake, finished)
		sealed := wire.Bytes()

		rd := NewProtectedReader(NewReader(bytes.NewReader(append(ccsRecords(MaxCompatCCS), sealed...))), recv)
		rd.AllowCompatCCS = true
		if rec, err := rd.Read(); err != nil || rec.Type != Handshake {
			t.Fatalf("%d records are allowed: %v", MaxCompatCCS, err)
		}

		send, recv = pair(t)
		wire.Reset()
		wr.Protect(send)
		wr.Write(Handshake, finished)
		rd = NewProtectedReader(NewReader(bytes.NewReader(append(ccsRecords(MaxCompatCCS+1), wire.Bytes()...))), recv)
		rd.AllowCompatCCS = true
		_, err := rd.Read()
		var re *Error
		if !errors.As(err, &re) || re.Alert != UnexpectedMessage {
			t.Errorf("%d records: %v", MaxCompatCCS+1, err)
		}
	})
}
