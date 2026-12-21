package handshake

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func seedHellos(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{3, 3})
	for _, ch := range []*ClientHello{
		baseHello(),
		baseHello(ServerNameExtension("example.com"), ALPNExtension("h2", "http/1.1"), SupportedVersionsExtension(0x0304)),
		baseHello(KeyShareExtension(KeyShare{29, make([]byte, 32)}), PaddingExtension(9)),
	} {
		b, err := ch.Marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	files, _ := filepath.Glob(filepath.Join("..", "testdata", "clienthello", "*.bin"))
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil || len(b) < 9 {
			continue
		}
		f.Add(b[9:]) // the ClientHello body: past the 5-byte record and 4-byte message headers
	}
}

// Whatever the bytes, ParseClientHello neither panics nor accepts something
// it cannot encode again, and what it accepts re-encodes to the same bytes.
func FuzzParseClientHello(f *testing.F) {
	seedHellos(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		ch, err := ParseClientHello(in)
		if err != nil {
			return
		}
		out, err := ch.Marshal()
		if err != nil {
			t.Fatalf("parsed but cannot be encoded: %v", err)
		}
		if !bytes.Equal(out, in) {
			t.Fatalf("re-encoded to % x, from % x", out, in)
		}
		// The fingerprints must cope with anything the parser accepts.
		ch.JA4('t')
		ch.JA3()
	})
}
