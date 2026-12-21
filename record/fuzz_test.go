package record

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func seeds(f *testing.F) {
	f.Add([]byte{})
	f.Add(Record{Handshake, VersionTLS10, []byte{1, 0, 0, 2, 3, 3}}.Marshal())
	f.Add(Record{Alert, VersionTLS12, MarshalAlert(LevelFatal, BadRecordMAC)}.Marshal())
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	two := append(Record{ChangeCipherSpec, VersionTLS12, []byte{1}}.Marshal(),
		Record{ApplicationData, VersionTLS12, bytes.Repeat([]byte{0xaa}, 40)}.Marshal()...)
	f.Add(two)
	var flight []byte
	for _, m := range []Message{msg(EncryptedExtensions, "ee"), msg(Certificate, "certificate"), msg(Finished, "done")} {
		flight = append(flight, m.Marshal()...)
	}
	f.Add(Record{Handshake, VersionTLS12, flight}.Marshal())
	f.Add(Record{Handshake, VersionTLS12, flight[:5]}.Marshal())
	// Real handshakes, from OpenSSL.
	files, _ := filepath.Glob(filepath.Join("..", "testdata", "records", "*.bin"))
	for _, name := range files {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
}

// Whatever the bytes, Read neither panics nor misreads: every record it
// returns marshals back to the exact bytes it came from.
func FuzzReader(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		rd := NewReader(bytes.NewReader(in))
		var out []byte
		for {
			rec, err := rd.Read()
			if err != nil {
				break
			}
			out = append(out, rec.Marshal()...)
		}
		if !bytes.HasPrefix(in, out) {
			t.Fatalf("records re-encode to % x, which is not the start of the input", out)
		}
	})
}

// The message reader never panics, never holds more than a record plus one
// capped message, and every message it returns is a complete well-formed one.
func FuzzMessageReader(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		mr := NewMessageReader(NewReader(bytes.NewReader(in)))
		mr.AllowCompatCCS = true
		mr.MaxMessage = 5000
		for {
			m, err := mr.Next()
			if err != nil {
				break
			}
			if len(m.Raw) != MessageHeaderLen+len(m.Body) || m.Raw[0] != byte(m.Type) || len(m.Body) > mr.MaxMessage {
				t.Fatalf("malformed message %v: raw %d body %d", m.Type, len(m.Raw), len(m.Body))
			}
			if again, rest := SplitMessages(m.Raw); len(again) != 1 || len(rest) != 0 {
				t.Fatal("a returned message does not split back into itself")
			}
			if mr.Buffered() > mr.MaxMessage+MessageHeaderLen+MaxCiphertext {
				t.Fatalf("%d bytes buffered", mr.Buffered())
			}
		}
		if mr.Buffered() > mr.MaxMessage+MessageHeaderLen+MaxCiphertext {
			t.Fatalf("%d bytes buffered", mr.Buffered())
		}
	})
}

// Splitting bytes into messages and joining them again changes nothing.
func FuzzSplitMessages(f *testing.F) {
	f.Add([]byte{})
	f.Add(msg(Finished, "abc").Marshal())
	f.Add([]byte{1, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		msgs, rest := SplitMessages(in)
		var out []byte
		for _, m := range msgs {
			out = append(out, m.Raw...)
		}
		out = append(out, rest...)
		if !bytes.Equal(in, out) {
			t.Fatal("split and joined bytes differ")
		}
	})
}
