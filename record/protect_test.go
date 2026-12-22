package record

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"testing"

	"github.com/Vasant18/Envelope/aead"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
)

func protectorFor(t testing.TB, suite uint16, key, iv []byte, limit uint64) *Protector {
	t.Helper()
	a, err := aead.New(suite, key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProtector(a, iv, limit)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func rfcKeys(t testing.TB, k rfc8448.Keys) *Protector {
	return protectorFor(t, keysched.AES128GCMSHA256.ID, k.Key, k.IV, 0)
}

func sealWire(t *testing.T, p *Protector, typ ContentType, content []byte) []byte {
	t.Helper()
	rec, err := p.Seal(typ, content, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Marshal()
}

// RFC 8448, section 3: the encrypted records of a whole handshake, byte for
// byte. The server's flight, the client's Finished, a session ticket,
// application data in both directions, and the closing alerts.
func TestRFC8448Records(t *testing.T) {
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	eq := func(what string, got []byte, want rfc8448.Hex) {
		t.Helper()
		if !bytes.Equal(got, want) {
			t.Errorf("%s:\n got  %x\n want %x", what, got, []byte(want))
		}
	}

	serverHS := rfcKeys(t, tr.ServerHandshakeKeys)
	clientHS := rfcKeys(t, tr.ClientHandshakeKeys)
	serverApp := rfcKeys(t, tr.ServerApplicationKeys)
	clientApp := rfcKeys(t, tr.ClientApplicationKeys)

	// The server's flight: EncryptedExtensions, Certificate, CertificateVerify
	// and Finished in one record, under the server's handshake key.
	eq("the server flight, sealed", sealWire(t, serverHS, Handshake, tr.ServerFlightPayload), tr.ServerFlightRecord)
	// The client's Finished, under the client's handshake key.
	eq("the client Finished, sealed", sealWire(t, clientHS, Handshake, tr.ClientFinished), tr.ClientFinishedRecord)

	// Then application keys. The server sends its ticket, then data, then an
	// alert, so its counter is 0, 1, 2; the client's data and alert are 0, 1.
	eq("the session ticket", sealWire(t, serverApp, Handshake, tr.NewSessionTicket), tr.NewSessionTicketRecord)
	eq("the client's application data", sealWire(t, clientApp, ApplicationData, tr.ClientApplicationData), tr.ClientApplicationDataRecord)
	eq("the server's application data", sealWire(t, serverApp, ApplicationData, tr.ClientApplicationData), tr.ServerApplicationDataRecord)
	closeNotify := MarshalAlert(LevelWarning, CloseNotify)
	eq("the client's alert", sealWire(t, clientApp, Alert, closeNotify), tr.ClientAlertRecord)
	eq("the server's alert", sealWire(t, serverApp, Alert, closeNotify), tr.ServerAlertRecord)
	if serverApp.Seq() != 3 || clientApp.Seq() != 2 || serverHS.Seq() != 1 || clientHS.Seq() != 1 {
		t.Errorf("counts %d %d %d %d", serverApp.Seq(), clientApp.Seq(), serverHS.Seq(), clientHS.Seq())
	}

	// And in the other direction: each record opens to what the RFC says it holds.
	open := func(p *Protector, wire []byte) (ContentType, []byte) {
		t.Helper()
		rec, err := NewReader(bytes.NewReader(wire)).Read()
		if err != nil {
			t.Fatal(err)
		}
		typ, content, err := p.Open(rec)
		if err != nil {
			t.Fatal(err)
		}
		return typ, content
	}
	rServerHS, rClientHS := rfcKeys(t, tr.ServerHandshakeKeys), rfcKeys(t, tr.ClientHandshakeKeys)
	rServerApp, rClientApp := rfcKeys(t, tr.ServerApplicationKeys), rfcKeys(t, tr.ClientApplicationKeys)
	for _, c := range []struct {
		name string
		p    *Protector
		wire rfc8448.Hex
		typ  ContentType
		want rfc8448.Hex
	}{
		{"server flight", rServerHS, tr.ServerFlightRecord, Handshake, tr.ServerFlightPayload},
		{"client Finished", rClientHS, tr.ClientFinishedRecord, Handshake, tr.ClientFinished},
		{"ticket", rServerApp, tr.NewSessionTicketRecord, Handshake, tr.NewSessionTicket},
		{"client data", rClientApp, tr.ClientApplicationDataRecord, ApplicationData, tr.ClientApplicationData},
		{"server data", rServerApp, tr.ServerApplicationDataRecord, ApplicationData, tr.ClientApplicationData},
		{"client alert", rClientApp, tr.ClientAlertRecord, Alert, []byte{1, 0}},
		{"server alert", rServerApp, tr.ServerAlertRecord, Alert, []byte{1, 0}},
	} {
		typ, content := open(c.p, c.wire)
		if typ != c.typ || !bytes.Equal(content, c.want) {
			t.Errorf("%s opened to a %s of %d bytes", c.name, typ, len(content))
		}
	}

	// The server's flight record is 679 bytes: 657 of content, 1 of type, 16 of tag.
	if len(tr.ServerFlightRecord) != 679 || len(tr.ServerFlightPayload)+1+16+HeaderLen != 679 {
		t.Error("the sizes in the RFC do not add up as expected")
	}
}

func TestNonceIsTheIVXORedWithTheCount(t *testing.T) {
	iv := []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab}
	p := protectorFor(t, keysched.AES128GCMSHA256.ID, make([]byte, 16), iv, 0)
	if n := p.nonce(); !bytes.Equal(n[:], iv) {
		t.Errorf("count 0: % x", n)
	}
	p.seq = 1
	if n := p.nonce(); n[11] != 0xab^1 || !bytes.Equal(n[:11], iv[:11]) {
		t.Errorf("count 1: % x", n)
	}
	p.seq = 0x0102030405060708
	n := p.nonce()
	want := append([]byte(nil), iv...)
	for i, b := range []byte{1, 2, 3, 4, 5, 6, 7, 8} {
		want[4+i] ^= b
	}
	if !bytes.Equal(n[:], want) {
		t.Errorf("a large count: % x, want % x", n, want)
	}
	// The first four bytes of the IV are never touched: the count is 64 bits.
	p.seq = ^uint64(0) >> 1
	if n := p.nonce(); !bytes.Equal(n[:4], iv[:4]) {
		t.Error("the high bytes of the IV changed")
	}
}

func TestAllThreeCiphersRoundTrip(t *testing.T) {
	for _, s := range []keysched.Suite{keysched.AES128GCMSHA256, keysched.AES256GCMSHA384, keysched.CHACHA20POLY1305SHA256} {
		t.Run(s.Name, func(t *testing.T) {
			key, iv := bytes.Repeat([]byte{7}, s.KeyLen), bytes.Repeat([]byte{9}, 12)
			send, recv := protectorFor(t, s.ID, key, iv, 0), protectorFor(t, s.ID, key, iv, 0)
			seen := map[string]bool{}
			for i, typ := range []ContentType{Handshake, ApplicationData, Alert, ApplicationData} {
				content := bytes.Repeat([]byte{byte(i)}, i*50)
				rec, err := send.Seal(typ, content, i)
				if err != nil {
					t.Fatal(err)
				}
				if rec.Type != ApplicationData || rec.Version != VersionTLS12 || len(rec.Fragment) != len(content)+1+i+16 {
					t.Fatalf("record %d: %v %#x %d bytes", i, rec.Type, rec.Version, len(rec.Fragment))
				}
				if seen[string(rec.Fragment)] {
					t.Fatal("two records came out equal")
				}
				seen[string(rec.Fragment)] = true
				gotType, got, err := recv.Open(rec)
				if err != nil || gotType != typ || !bytes.Equal(got, content) {
					t.Fatalf("record %d opened to %v %x (%v)", i, gotType, got, err)
				}
			}
		})
	}
}

func pair(t *testing.T) (send, recv *Protector) {
	key, iv := bytes.Repeat([]byte{3}, 16), bytes.Repeat([]byte{5}, 12)
	return protectorFor(t, keysched.AES128GCMSHA256.ID, key, iv, 0), protectorFor(t, keysched.AES128GCMSHA256.ID, key, iv, 0)
}

// Every bit of a record is authenticated: its header too, because the header
// is the associated data.
func TestEveryBitOfARecordIsAuthenticated(t *testing.T) {
	send, _ := pair(t)
	rec, _ := send.Seal(ApplicationData, []byte("card=4111111111111111"), 0)
	wire := rec.Marshal()
	for bit := 0; bit < len(wire)*8; bit++ {
		bad := bytes.Clone(wire)
		bad[bit/8] ^= 1 << (bit % 8)
		_, recv := pair(t)
		parsed, err := NewReader(bytes.NewReader(bad)).Read()
		if err != nil {
			continue // a changed type, version or length the reader already refuses
		}
		if parsed.Type != ApplicationData {
			_, _, err = recv.Open(parsed)
			wantAlert(t, err, UnexpectedMessage)
			continue
		}
		if _, _, err := recv.Open(parsed); err == nil {
			t.Fatalf("flipped bit %d accepted", bit)
		}
	}
}

func TestRecordsMustArriveOnceAndInOrder(t *testing.T) {
	send, recv := pair(t)
	var recs []Record
	for i := 0; i < 4; i++ {
		r, _ := send.Seal(ApplicationData, []byte{byte(i)}, 0)
		recs = append(recs, r)
	}
	// Out of order.
	if _, _, err := recv.Open(recs[1]); err == nil {
		t.Fatal("record 1 opened first")
	} else {
		wantAlert(t, err, BadRecordMAC)
	}
	// In order, once each.
	for i := 0; i < 4; i++ {
		if _, c, err := recv.Open(recs[i]); err != nil || c[0] != byte(i) {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	// A replay of a record already read.
	_, err := func() (ContentType, error) { typ, _, err := recv.Open(recs[3]); return typ, err }()
	wantAlert(t, err, BadRecordMAC)

	// A dropped record: the next one does not open.
	send2, recv2 := pair(t)
	send2.Seal(ApplicationData, []byte("lost"), 0)
	next, _ := send2.Seal(ApplicationData, []byte("next"), 0)
	_, _, err = recv2.Open(next)
	wantAlert(t, err, BadRecordMAC)

	// A record from another direction's key.
	other := protectorFor(t, keysched.AES128GCMSHA256.ID, bytes.Repeat([]byte{4}, 16), bytes.Repeat([]byte{5}, 12), 0)
	foreign, _ := other.Seal(ApplicationData, []byte("x"), 0)
	_, recv3 := pair(t)
	_, _, err = recv3.Open(foreign)
	wantAlert(t, err, BadRecordMAC)
}

func TestOpenRefusals(t *testing.T) {
	send, _ := pair(t)
	good, _ := send.Seal(ApplicationData, []byte("x"), 0)

	t.Run("a plaintext handshake record after the keys changed", func(t *testing.T) {
		_, recv := pair(t)
		_, _, err := recv.Open(Record{Type: Handshake, Version: VersionTLS12, Fragment: good.Fragment})
		wantAlert(t, err, UnexpectedMessage)
	})
	t.Run("a record too short to hold a tag", func(t *testing.T) {
		_, recv := pair(t)
		for _, n := range []int{0, 1, 16} {
			_, _, err := recv.Open(Record{Type: ApplicationData, Version: VersionTLS12, Fragment: make([]byte, n)})
			wantAlert(t, err, BadRecordMAC)
		}
	})
	t.Run("a record over the limit", func(t *testing.T) {
		_, recv := pair(t)
		_, _, err := recv.Open(Record{Type: ApplicationData, Version: VersionTLS12, Fragment: make([]byte, MaxCiphertext+1)})
		wantAlert(t, err, RecordOverflow)
	})

	// Records sealed around a bad inner plaintext, as a hostile sender could.
	sealInner := func(t *testing.T, inner []byte) Record {
		s, _ := pair(t)
		ad := additionalData(VersionTLS12, len(inner)+s.aead.Overhead())
		n := s.nonce()
		return Record{Type: ApplicationData, Version: VersionTLS12, Fragment: s.aead.Seal(nil, n[:], inner, ad[:])}
	}
	t.Run("nothing but padding", func(t *testing.T) {
		_, recv := pair(t)
		for _, n := range []int{1, 2, 40} { // an empty inner plaintext is a bare tag, too short to open
			recv.seq = 0
			_, _, err := recv.Open(sealInner(t, make([]byte, n)))
			wantAlert(t, err, UnexpectedMessage)
		}
	})
	t.Run("an unknown inner content type", func(t *testing.T) {
		_, recv := pair(t)
		for _, typ := range []byte{1, 19, 24, 255} {
			recv.seq = 0
			_, _, err := recv.Open(sealInner(t, []byte{'a', typ, 0, 0}))
			wantAlert(t, err, UnexpectedMessage)
		}
	})
	t.Run("change_cipher_spec inside protection", func(t *testing.T) {
		_, recv := pair(t)
		_, _, err := recv.Open(sealInner(t, []byte{1, byte(ChangeCipherSpec)}))
		wantAlert(t, err, UnexpectedMessage)
	})
	t.Run("content over 2^14", func(t *testing.T) {
		_, recv := pair(t)
		inner := append(make([]byte, MaxPlaintext+1), byte(ApplicationData))
		inner[0] = 1
		_, _, err := recv.Open(sealInner(t, inner))
		wantAlert(t, err, RecordOverflow)
	})
}

func TestPaddingHidesTheLength(t *testing.T) {
	send, recv := pair(t)
	for _, c := range []struct{ n, pad int }{{0, 0}, {0, 5}, {10, 0}, {10, 100}, {1000, 7}, {MaxPlaintext, 0}} {
		content := bytes.Repeat([]byte{0xab}, c.n)
		rec, err := send.Seal(Handshake, content, c.pad)
		if err != nil {
			t.Fatal(err)
		}
		if len(rec.Fragment) != c.n+1+c.pad+16 {
			t.Errorf("content %d padding %d: %d bytes", c.n, c.pad, len(rec.Fragment))
		}
		typ, got, err := recv.Open(rec)
		if err != nil || typ != Handshake || !bytes.Equal(got, content) {
			t.Fatalf("content %d padding %d: %v", c.n, c.pad, err)
		}
	}
	// Content that itself ends in zero bytes is not mistaken for padding,
	// because the type byte follows it.
	rec, _ := send.Seal(ApplicationData, []byte{1, 0, 0, 0}, 3)
	if _, got, err := recv.Open(rec); err != nil || !bytes.Equal(got, []byte{1, 0, 0, 0}) {
		t.Errorf("trailing zeros of the content: %x %v", got, err)
	}
}

func TestSealLimits(t *testing.T) {
	send, _ := pair(t)
	if _, err := send.Seal(ApplicationData, make([]byte, MaxPlaintext), 0); err != nil {
		t.Errorf("content of exactly 2^14: %v", err)
	}
	if _, err := send.Seal(ApplicationData, make([]byte, MaxPlaintext+1), 0); err == nil {
		t.Error("content of 2^14+1 was sealed")
	}
	if max := send.MaxPadding(MaxPlaintext); max != 239 { // 256 allowed, minus the tag and the type byte
		t.Errorf("most padding for full content: %d", max)
	}
	if rec, err := send.Seal(ApplicationData, make([]byte, MaxPlaintext), send.MaxPadding(MaxPlaintext)); err != nil || len(rec.Fragment) != MaxCiphertext {
		t.Errorf("the largest legal record: %v", err)
	}
	if _, err := send.Seal(ApplicationData, make([]byte, MaxPlaintext), send.MaxPadding(MaxPlaintext)+1); err == nil {
		t.Error("padding past the record limit was sealed")
	}
	if _, err := send.Seal(ApplicationData, nil, -1); err == nil {
		t.Error("negative padding was sealed")
	}
	if _, err := send.Seal(24, nil, 0); err == nil {
		t.Error("an invalid content type was sealed")
	}
	if rec, err := send.Seal(ApplicationData, nil, 0); err != nil || len(rec.Fragment) != 17 {
		t.Errorf("empty application data: %v", err)
	}
}

func TestKeyUpdateIsRequiredAtTheLimit(t *testing.T) {
	p := protectorFor(t, keysched.AES128GCMSHA256.ID, make([]byte, 16), make([]byte, 12), 3)
	for i := 0; i < 3; i++ {
		if _, err := p.Seal(ApplicationData, []byte{1}, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.Seal(ApplicationData, []byte{1}, 0); !errors.Is(err, ErrKeyUpdateRequired) {
		t.Fatalf("%v", err)
	}
	if p.Seq() != 3 {
		t.Error("a refused record used a count")
	}
	// The 64-bit count itself never wraps.
	q := protectorFor(t, keysched.CHACHA20POLY1305SHA256.ID, make([]byte, 32), make([]byte, 12), 0)
	q.seq = ^uint64(0)
	if _, err := q.Seal(ApplicationData, []byte{1}, 0); !errors.Is(err, ErrKeyUpdateRequired) {
		t.Fatalf("at the end of the count: %v", err)
	}
	if aead.RecordLimit(keysched.AES128GCMSHA256.ID) != 23726566 || aead.RecordLimit(keysched.CHACHA20POLY1305SHA256.ID) != ^uint64(0) {
		t.Errorf("record limits %d and %d", aead.RecordLimit(keysched.AES128GCMSHA256.ID), aead.RecordLimit(keysched.CHACHA20POLY1305SHA256.ID))
	}
}

func TestNewProtectorRefusesAnIVOfTheWrongLength(t *testing.T) {
	a, _ := aead.New(keysched.AES128GCMSHA256.ID, make([]byte, 16))
	for _, n := range []int{0, 8, 11, 13} {
		if _, err := NewProtector(a, make([]byte, n), 0); err == nil {
			t.Errorf("an IV of %d bytes was accepted", n)
		}
	}
	var _ cipher.AEAD = a
}

// A Writer that protects, read back through a ProtectedReader.
func TestWriterAndProtectedReader(t *testing.T) {
	send, recv := pair(t)
	var wire bytes.Buffer
	wr := NewWriter(&wire)
	wr.Protect(send)
	payload := make([]byte, 40000)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	if n, err := wr.Write(ApplicationData, payload); err != nil || n != len(payload) {
		t.Fatalf("%d %v", n, err)
	}
	// A compatibility change_cipher_spec in plaintext may sit among them.
	wr.Protect(nil)
	wr.Write(ChangeCipherSpec, []byte{1})
	wr.Protect(send)
	wr.Write(Alert, MarshalAlert(LevelWarning, CloseNotify))

	rd := NewProtectedReader(NewReader(&wire), recv)
	rd.AllowCompatCCS = true
	var got []byte
	var sizes []int
	for {
		rec, err := rd.Read()
		if err != nil {
			t.Fatal(err)
		}
		if rec.Type == Alert {
			a, _ := ParseAlert(rec.Fragment)
			if a.Description != CloseNotify {
				t.Fatalf("%v", a)
			}
			break
		}
		if rec.Type != ApplicationData {
			t.Fatalf("type %v", rec.Type)
		}
		got = append(got, rec.Fragment...)
		sizes = append(sizes, len(rec.Fragment))
	}
	if !bytes.Equal(got, payload) || len(sizes) != 3 || sizes[0] != 16384 || sizes[2] != 7232 {
		t.Errorf("payload equal %v, record contents %v", bytes.Equal(got, payload), sizes)
	}
	if _, err := rd.Read(); err != io.EOF {
		t.Errorf("end: %v", err)
	}
}

func TestPadBlockMakesDifferentLengthsLookAlike(t *testing.T) {
	lengths := map[int]bool{}
	for _, n := range []int{1, 20, 100, 200, 250} {
		send, recv := pair(t)
		var wire bytes.Buffer
		wr := NewWriter(&wire)
		wr.Protect(send)
		wr.PadBlock = 256
		content := bytes.Repeat([]byte{'x'}, n)
		wr.Write(ApplicationData, content)
		rec, err := NewReader(bytes.NewReader(wire.Bytes())).Read()
		if err != nil {
			t.Fatal(err)
		}
		lengths[len(rec.Fragment)] = true
		if _, got, err := recv.Open(rec); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
	if len(lengths) != 1 {
		t.Errorf("padded records still have %d different lengths: %v", len(lengths), lengths)
	}
	for l := range lengths {
		if (l-16)%256 != 0 {
			t.Errorf("a record of %d bytes is not a whole number of blocks plus a tag", l)
		}
	}

	// The full-size record cannot grow past the limit, so it is padded as far as it may.
	send, _ := pair(t)
	var wire bytes.Buffer
	wr := NewWriter(&wire)
	wr.Protect(send)
	wr.PadBlock = 4096
	wr.Write(ApplicationData, make([]byte, MaxPlaintext))
	if rec, _ := NewReader(&wire).Read(); len(rec.Fragment) > MaxCiphertext {
		t.Errorf("a padded record of %d bytes", len(rec.Fragment))
	}
}

func TestMessagesOverProtectedRecords(t *testing.T) {
	send, recv := pair(t)
	var wire bytes.Buffer
	wr := NewWriter(&wire)
	wr.Protect(send)
	wr.MaxFragment = 50
	msgs := []Message{
		{Type: EncryptedExtensions, Body: bytes.Repeat([]byte{1}, 10)},
		{Type: Certificate, Body: bytes.Repeat([]byte{2}, 300)},
		{Type: Finished, Body: bytes.Repeat([]byte{3}, 32)},
	}
	if err := NewMessageWriter(wr).Write(msgs...); err != nil {
		t.Fatal(err)
	}
	mr := NewMessageReader(NewProtectedReader(NewReader(&wire), recv))
	for i, want := range msgs {
		got, err := mr.Next()
		if err != nil || got.Type != want.Type || !bytes.Equal(got.Body, want.Body) {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	if err := mr.AtBoundary(); err != nil {
		t.Error(err)
	}

	// An alert inside protection ends the handshake, as it would in the clear.
	send2, recv2 := pair(t)
	var wire2 bytes.Buffer
	wr2 := NewWriter(&wire2)
	wr2.Protect(send2)
	wr2.Write(Alert, MarshalAlert(LevelFatal, HandshakeFailure))
	_, err := NewMessageReader(NewProtectedReader(NewReader(&wire2), recv2)).Next()
	var a *AlertError
	if !errors.As(err, &a) || a.Description != HandshakeFailure {
		t.Errorf("%v", err)
	}
}

func FuzzOpen(f *testing.F) {
	a, err := aead.New(keysched.AES128GCMSHA256.ID, bytes.Repeat([]byte{3}, 16))
	if err != nil {
		f.Fatal(err)
	}
	send, err := NewProtector(a, bytes.Repeat([]byte{5}, 12), 0)
	if err != nil {
		f.Fatal(err)
	}
	good, _ := send.Seal(Handshake, []byte("hello"), 2)
	f.Add(good.Fragment, uint16(VersionTLS12))
	f.Add([]byte{}, uint16(0))
	f.Add(make([]byte, 17), uint16(0x0303))
	f.Fuzz(func(t *testing.T, fragment []byte, version uint16) {
		_, recv := pair(t)
		typ, content, err := recv.Open(Record{Type: ApplicationData, Version: version, Fragment: fragment})
		if err == nil && (!typ.Valid() || typ == ChangeCipherSpec || len(content) > MaxPlaintext) {
			t.Fatalf("opened to %v with %d bytes", typ, len(content))
		}
	})
}

func FuzzSealOpen(f *testing.F) {
	f.Add(byte(22), []byte("hello"), 3)
	f.Add(byte(23), []byte{}, 0)
	f.Fuzz(func(t *testing.T, typ byte, content []byte, padding int) {
		send, recv := pair(t)
		rec, err := send.Seal(ContentType(typ), content, padding)
		if err != nil {
			return
		}
		if typ := ContentType(typ); typ == ChangeCipherSpec {
			// Sealed, but refused on opening: a peer must not send it.
			if _, _, err := recv.Open(rec); err == nil {
				t.Fatal("change_cipher_spec opened under protection")
			}
			return
		}
		gotType, got, err := recv.Open(rec)
		if err != nil || gotType != ContentType(typ) || !bytes.Equal(got, content) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

// additionalData is the header of a protected record, which is its associated data.
func additionalData(version uint16, length int) [HeaderLen]byte {
	var ad [HeaderLen]byte
	putHeader(ad[:], ApplicationData, version, length)
	return ad
}
