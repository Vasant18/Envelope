package keysched

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"
)

// ExpandLabel never panics, and either refuses or returns exactly what was
// asked for.
func FuzzExpandLabel(f *testing.F) {
	f.Add("key", []byte{}, 16)
	f.Add("derived", bytes.Repeat([]byte{1}, 32), 32)
	f.Add("", []byte{}, 0)
	f.Add("x", bytes.Repeat([]byte{1}, 300), 70000)
	secret := bytes.Repeat([]byte{7}, 32)
	f.Fuzz(func(t *testing.T, label string, context []byte, length int) {
		out, err := ExpandLabel(sha256.New, secret, label, context, length)
		if err != nil {
			return
		}
		if len(out) != length {
			t.Fatalf("asked for %d bytes, got %d", length, len(out))
		}
	})
}

// Expand agrees with the standard library for any input it accepts.
func FuzzExpandAgainstStdlib(f *testing.F) {
	f.Add([]byte("info"), 42)
	f.Add([]byte{}, 0)
	f.Add(bytes.Repeat([]byte{9}, 200), 8160)
	prk := bytes.Repeat([]byte{3}, 32)
	f.Fuzz(func(t *testing.T, info []byte, length int) {
		got, err := Expand(sha256.New, prk, info, length)
		if length < 0 {
			// The standard library panics on a negative length instead of
			// returning an error; this code must return one.
			if err == nil {
				t.Fatal("a negative length was accepted")
			}
			return
		}
		want, werr := hkdf.Expand(sha256.New, prk, string(info), length)
		if (err == nil) != (werr == nil) {
			t.Fatalf("length %d: ours %v, the standard library's %v", length, err, werr)
		}
		if err == nil && !bytes.Equal(got, want) {
			t.Fatalf("outputs differ for length %d", length)
		}
	})
}
