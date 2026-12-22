package chacha20poly1305

import "testing"

func BenchmarkSeal16K(b *testing.B) {
	a, _ := New(make([]byte, KeySize))
	nonce := make([]byte, NonceSize)
	msg := make([]byte, 16<<10)
	out := make([]byte, 0, len(msg)+Overhead)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		out = a.Seal(out[:0], nonce, msg, nil)
	}
}

func BenchmarkOpen16K(b *testing.B) {
	a, _ := New(make([]byte, KeySize))
	nonce := make([]byte, NonceSize)
	sealed := a.Seal(nil, nonce, make([]byte, 16<<10), nil)
	out := make([]byte, 0, len(sealed))
	b.SetBytes(16 << 10)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var err error
		if out, err = a.Open(out[:0], nonce, sealed, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkChaCha20Only16K(b *testing.B) {
	key := loadKey(make([]byte, KeySize))
	nonce := loadNonce(make([]byte, NonceSize))
	msg := make([]byte, 16<<10)
	b.SetBytes(int64(len(msg)))
	for i := 0; i < b.N; i++ {
		xorKeyStream(msg, msg, &key, 1, &nonce)
	}
}

func BenchmarkPoly1305Only16K(b *testing.B) {
	var key [32]byte
	msg := make([]byte, 16<<10)
	b.SetBytes(int64(len(msg)))
	for i := 0; i < b.N; i++ {
		p := newPoly1305(&key)
		p.Write(msg)
		p.Sum()
	}
}
