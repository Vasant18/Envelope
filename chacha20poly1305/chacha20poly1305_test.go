package chacha20poly1305

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Vasant18/Envelope/internal/rfc8439"
)

func vectors(t testing.TB) *rfc8439.Vectors {
	t.Helper()
	v, err := rfc8439.Load()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func word(t testing.TB, s string) uint32 {
	t.Helper()
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(n)
}

// RFC 8439, section 2.1.1.
func TestQuarterRound(t *testing.T) {
	v := vectors(t)
	in, out := v.QuarterRound.In, v.QuarterRound.Out
	a, b, c, d := quarterRound(word(t, in[0]), word(t, in[1]), word(t, in[2]), word(t, in[3]))
	if a != word(t, out[0]) || b != word(t, out[1]) || c != word(t, out[2]) || d != word(t, out[3]) {
		t.Errorf("%08x %08x %08x %08x", a, b, c, d)
	}
}

// RFC 8439, appendix A.1: the keystream blocks, from several counters.
func TestKeystreamBlocks(t *testing.T) {
	for i, c := range vectors(t).Block {
		key, nonce := loadKey(c.Key), loadNonce(c.Nonce)
		var out [64]byte
		block(&out, &key, uint32(c.Counter), &nonce)
		if !bytes.Equal(out[:], c.Keystream) {
			t.Errorf("vector %d, counter %d:\n got  %x\n want %x", i+1, c.Counter, out[:], []byte(c.Keystream))
		}
	}
}

// RFC 8439, appendix A.2: whole messages, including ones that span blocks.
func TestChaCha20Encryption(t *testing.T) {
	for i, c := range vectors(t).Encrypt {
		key, nonce := loadKey(c.Key), loadNonce(c.Nonce)
		got := make([]byte, len(c.Plaintext))
		xorKeyStream(got, c.Plaintext, &key, uint32(c.Counter), &nonce)
		if !bytes.Equal(got, c.Ciphertext) {
			t.Errorf("vector %d: %x", i+1, got)
		}
		// Decrypting is the same operation, and works in place.
		back := append([]byte(nil), got...)
		xorKeyStream(back, back, &key, uint32(c.Counter), &nonce)
		if !bytes.Equal(back, c.Plaintext) {
			t.Errorf("vector %d: decryption in place differs", i+1)
		}
	}
}

// RFC 8439, appendix A.3: eleven messages, among them the keys that force the
// final reduction modulo 2^130 - 5 and the carries to their limits.
func TestPoly1305Vectors(t *testing.T) {
	for i, c := range vectors(t).Poly1305 {
		var key [32]byte
		copy(key[:], c.Key)
		for _, chunk := range []int{len(c.Text), 1, 7, 16, 17, 33} {
			p := newPoly1305(&key)
			for rest := []byte(c.Text); len(rest) > 0; {
				n := min(max(chunk, 1), len(rest))
				p.Write(rest[:n])
				rest = rest[n:]
			}
			tag := p.Sum()
			if !bytes.Equal(tag[:], c.Tag) {
				t.Errorf("vector %d, written in pieces of %d: %x, want %x", i+1, chunk, tag, []byte(c.Tag))
			}
		}
	}
}

// RFC 8439, appendix A.4: the one-time key is the first half of block 0.
func TestPoly1305KeyGeneration(t *testing.T) {
	for i, c := range vectors(t).PolyKey {
		key, nonce := loadKey(c.Key), loadNonce(c.Nonce)
		var out [64]byte
		block(&out, &key, 0, &nonce)
		if !bytes.Equal(out[:32], c.PolyKey) {
			t.Errorf("vector %d: %x", i+1, out[:32])
		}
	}
}

// RFC 8439, section 2.8.2.
func TestAEADExample(t *testing.T) {
	v := vectors(t).AEAD
	nonce := append(append([]byte(nil), v.Constant...), v.IV...)
	a, err := New(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := a.Seal(nil, nonce, v.Plaintext, v.AAD)
	want := append(append([]byte(nil), v.Ciphertext...), v.Tag...)
	if !bytes.Equal(sealed, want) {
		t.Errorf("sealed:\n got  %x\n want %x", sealed, want)
	}
	opened, err := a.Open(nil, nonce, want, v.AAD)
	if err != nil || !bytes.Equal(opened, v.Plaintext) {
		t.Errorf("opened %q (%v)", opened, err)
	}
}

// RFC 8439, appendix A.5: a received message, 265 bytes, checked and opened.
func TestAEADDecryption(t *testing.T) {
	v := vectors(t).Decrypt
	a, err := New(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	in := append(append([]byte(nil), v.Ciphertext...), v.Tag...)
	got, err := a.Open(nil, v.Nonce, in, v.AAD)
	if err != nil || !bytes.Equal(got, v.Plaintext) {
		t.Fatalf("%v", err)
	}
}

// Changing any one bit of the nonce, the data, the tag or the key makes Open
// refuse, and refuse before releasing any plaintext.
func TestEveryBitIsAuthenticated(t *testing.T) {
	v := vectors(t).AEAD
	nonce := append(append([]byte(nil), v.Constant...), v.IV...)
	a, _ := New(v.Key)
	sealed := a.Seal(nil, nonce, v.Plaintext, v.AAD)

	flip := func(b []byte, bit int) []byte {
		out := append([]byte(nil), b...)
		out[bit/8] ^= 1 << (bit % 8)
		return out
	}
	for bit := 0; bit < len(sealed)*8; bit++ {
		if out, err := a.Open(nil, nonce, flip(sealed, bit), v.AAD); err == nil || out != nil {
			t.Fatalf("flipped bit %d of the sealed message accepted", bit)
		}
	}
	for bit := 0; bit < len(v.AAD)*8; bit++ {
		if _, err := a.Open(nil, nonce, sealed, flip(v.AAD, bit)); err == nil {
			t.Fatalf("flipped bit %d of the associated data accepted", bit)
		}
	}
	for bit := 0; bit < len(nonce)*8; bit++ {
		if _, err := a.Open(nil, flip(nonce, bit), sealed, v.AAD); err == nil {
			t.Fatalf("flipped bit %d of the nonce accepted", bit)
		}
	}
	for bit := 0; bit < len(v.Key)*8; bit++ {
		other, _ := New(flip(v.Key, bit))
		if _, err := other.Open(nil, nonce, sealed, v.AAD); err == nil {
			t.Fatalf("flipped bit %d of the key accepted", bit)
		}
	}
	// A longer or shorter associated data is a different message too.
	if _, err := a.Open(nil, nonce, sealed, append(append([]byte(nil), v.AAD...), 0)); err == nil {
		t.Error("an extra zero byte of associated data accepted")
	}
	if _, err := a.Open(nil, nonce, sealed, nil); err == nil {
		t.Error("no associated data accepted")
	}
}

func TestSealOpenRoundTripAtEveryBoundary(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	a, _ := New(key)
	nonce := make([]byte, 12)
	for n := 0; n <= 300; n++ {
		for _, adLen := range []int{0, 1, 15, 16, 17, 40} {
			plain := make([]byte, n)
			ad := make([]byte, adLen)
			rand.Read(plain)
			rand.Read(ad)
			rand.Read(nonce)
			sealed := a.Seal(nil, nonce, plain, ad)
			if len(sealed) != n+Overhead {
				t.Fatalf("sealed length %d for %d bytes", len(sealed), n)
			}
			got, err := a.Open(nil, nonce, sealed, ad)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("round trip of %d bytes with %d of associated data: %v", n, adLen, err)
			}
		}
	}
}

func TestAppendAndInPlaceSemantics(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	a, _ := New(key)
	nonce := make([]byte, 12)
	plain := []byte("append to a prefix")

	sealed := a.Seal([]byte("prefix:"), nonce, plain, nil)
	if !bytes.HasPrefix(sealed, []byte("prefix:")) || !bytes.Equal(sealed[7:], a.Seal(nil, nonce, plain, nil)) {
		t.Error("Seal did not append to dst")
	}
	opened, err := a.Open([]byte("pt:"), nonce, sealed[7:], nil)
	if err != nil || string(opened) != "pt:"+string(plain) {
		t.Errorf("Open did not append to dst: %q %v", opened, err)
	}
	// Exactly overlapping buffers, as the record layer uses them.
	buf := append([]byte(nil), plain...)
	buf = append(buf, make([]byte, Overhead)...)
	inPlace := a.Seal(buf[:0], nonce, buf[:len(plain)], nil)
	if !bytes.Equal(inPlace, a.Seal(nil, nonce, plain, nil)) {
		t.Error("Seal in place differs")
	}
	back, err := a.Open(inPlace[:0], nonce, inPlace, nil)
	if err != nil || !bytes.Equal(back, plain) {
		t.Errorf("Open in place: %q %v", back, err)
	}
}

func TestRefusals(t *testing.T) {
	if _, err := New(make([]byte, 31)); err == nil {
		t.Error("a 31-byte key was accepted")
	}
	a, _ := New(make([]byte, 32))
	for _, n := range []int{0, 1, Overhead - 1} {
		if _, err := a.Open(nil, make([]byte, 12), make([]byte, n), nil); err == nil {
			t.Errorf("a ciphertext of %d bytes was accepted", n)
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("a nonce of 11 bytes did not panic")
			}
		}()
		a.Seal(nil, make([]byte, 11), nil, nil)
	}()
	if a.NonceSize() != 12 || a.Overhead() != 16 {
		t.Error("sizes")
	}
}

// A second implementation of Poly1305, from the RFC's pseudocode over
// math/big, for comparison with the limb arithmetic.
func polyReference(key [32]byte, msg []byte) [16]byte {
	le := func(b []byte) *big.Int {
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(r)
	}
	r := le(key[:16])
	r.And(r, mustBig("0ffffffc0ffffffc0ffffffc0fffffff"))
	s := le(key[16:])
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := min(i+16, len(msg))
		n := le(append(append([]byte(nil), msg[i:end]...), 1))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	var out [16]byte
	low := new(big.Int).And(acc, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)))
	b := low.Bytes()
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func mustBig(hexStr string) *big.Int {
	n, ok := new(big.Int).SetString(hexStr, 16)
	if !ok {
		panic("bad hex")
	}
	return n
}

func TestPoly1305AgainstTheBigIntegerReference(t *testing.T) {
	rng := mrand.New(mrand.NewSource(1))
	for i := 0; i < 3000; i++ {
		var key [32]byte
		rng.Read(key[:])
		switch i % 4 { // keys at the extremes exercise the carries
		case 1:
			for j := range key[:16] {
				key[j] = 0xff
			}
		case 2:
			for j := range key[16:] {
				key[16+j] = 0xff
			}
		case 3:
			key = [32]byte{}
		}
		msg := make([]byte, rng.Intn(200))
		rng.Read(msg)
		if i%5 == 0 {
			for j := range msg {
				msg[j] = 0xff
			}
		}
		p := newPoly1305(&key)
		p.Write(msg)
		got := p.Sum()
		if want := polyReference(key, msg); got != want {
			t.Fatalf("key %x, message of %d bytes: %x, want %x", key, len(msg), got, want)
		}
	}
}

// The reference itself, on the RFC's own example, so it can be trusted.
func TestReferenceMatchesTheRFC(t *testing.T) {
	for i, c := range vectors(t).Poly1305 {
		var key [32]byte
		copy(key[:], c.Key)
		if got := polyReference(key, c.Text); !bytes.Equal(got[:], c.Tag) {
			t.Errorf("vector %d: %x", i+1, got)
		}
	}
}

// Words round trip: the counter really is 32 bits, little-endian.
func TestCounterAndNonceLayout(t *testing.T) {
	var key [8]uint32
	nonce := [3]uint32{1, 2, 3}
	var a, b [64]byte
	block(&a, &key, 5, &nonce)
	block(&b, &key, 6, &nonce)
	if bytes.Equal(a[:], b[:]) {
		t.Error("the counter does not change the block")
	}
	n := loadNonce([]byte{1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0})
	if n != nonce {
		t.Errorf("nonce %v", n)
	}
}

func FuzzSealOpen(f *testing.F) {
	f.Add([]byte("hello"), []byte("aad"), byte(1))
	f.Add([]byte{}, []byte{}, byte(0))
	f.Add(bytes.Repeat([]byte{0xff}, 130), []byte{1}, byte(9))
	f.Fuzz(func(t *testing.T, plain, ad []byte, seed byte) {
		key := bytes.Repeat([]byte{seed}, 32)
		nonce := bytes.Repeat([]byte{seed + 1}, 12)
		a, _ := New(key)
		sealed := a.Seal(nil, nonce, plain, ad)
		got, err := a.Open(nil, nonce, sealed, ad)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip: %v", err)
		}
		if len(sealed) > 0 {
			sealed[len(sealed)-1] ^= 1
			if _, err := a.Open(nil, nonce, sealed, ad); err == nil {
				t.Fatal("a changed tag was accepted")
			}
		}
	})
}

func FuzzPoly1305(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, 32), []byte("Cryptographic Forum Research Group"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xff}, 48))
	f.Fuzz(func(t *testing.T, key, msg []byte) {
		if len(key) != 32 {
			return
		}
		var k [32]byte
		copy(k[:], key)
		p := newPoly1305(&k)
		// In two uneven writes, so the buffering is exercised too.
		split := len(msg) / 3
		p.Write(msg[:split])
		p.Write(msg[split:])
		if got, want := p.Sum(), polyReference(k, msg); got != want {
			t.Fatalf("%x, want %x", got, want)
		}
	})
}

// Random cases with the answers OpenSSL gave (testdata/gen.py): an
// implementation written by other people, on inputs nobody chose.
func TestAgainstOpenSSL(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "openssl.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		ChaCha20 []struct {
			Key, Nonce, Plaintext, Ciphertext string
			Counter                           uint32
		}
		Poly1305 []struct{ Key, Message, Tag string }
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.ChaCha20) < 50 || len(d.Poly1305) < 50 {
		t.Fatalf("%d and %d cases", len(d.ChaCha20), len(d.Poly1305))
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, c := range d.ChaCha20 {
		key, nonce := loadKey(unhex(c.Key)), loadNonce(unhex(c.Nonce))
		plain := unhex(c.Plaintext)
		got := make([]byte, len(plain))
		xorKeyStream(got, plain, &key, c.Counter, &nonce)
		if !bytes.Equal(got, unhex(c.Ciphertext)) {
			t.Errorf("ChaCha20 case %d (%d bytes, counter %d) differs from OpenSSL", i, len(plain), c.Counter)
		}
	}
	for i, c := range d.Poly1305 {
		var key [32]byte
		copy(key[:], unhex(c.Key))
		p := newPoly1305(&key)
		p.Write(unhex(c.Message))
		if tag := p.Sum(); hex.EncodeToString(tag[:]) != c.Tag {
			t.Errorf("Poly1305 case %d (%d bytes) differs from OpenSSL", i, len(c.Message)/2)
		}
	}
}
