package keysched

import (
	"bytes"
	"testing"
)

// A HelloRetryRequest replaces the first ClientHello in the transcript with a
// message_hash message: the type 254, a 3-byte length, and the hash of that
// ClientHello.
func TestMessageHashReplacesTheFirstClientHello(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1302, 0x1303} {
		s, _ := SuiteByID(id)
		ch1 := []byte("pretend this is the first ClientHello message, header included")
		tx := NewTranscript(s)
		tx.Add(ch1)
		tx.ReplaceWithMessageHash()

		h := s.Hash()
		h.Write(ch1)
		inner := h.Sum(nil)
		want := s.Hash()
		want.Write(append([]byte{254, 0, 0, byte(len(inner))}, inner...))
		if !bytes.Equal(tx.Sum(), want.Sum(nil)) {
			t.Errorf("%s: the transcript is not the hash of a message_hash message", s.Name)
		}
		// It goes on from there.
		tx.Add([]byte("HelloRetryRequest"))
		want.Write([]byte("HelloRetryRequest"))
		if !bytes.Equal(tx.Sum(), want.Sum(nil)) {
			t.Errorf("%s: later messages do not follow it", s.Name)
		}
		// And it is not the transcript of the ClientHello itself.
		plain := NewTranscript(s)
		plain.Add(ch1)
		plain.Add([]byte("HelloRetryRequest"))
		if bytes.Equal(plain.Sum(), tx.Sum()) {
			t.Errorf("%s: the replacement changed nothing", s.Name)
		}
	}
}
