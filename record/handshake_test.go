package record

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"
)

func msg(t HandshakeType, body string) Message {
	m := Message{Type: t, Body: []byte(body)}
	m.Raw = m.Marshal()
	return m
}

func wireOf(frags ...[]byte) *bytes.Reader {
	var b []byte
	for _, f := range frags {
		b = append(b, Record{Handshake, VersionTLS12, f}.Marshal()...)
	}
	return bytes.NewReader(b)
}

func TestMessageHeader(t *testing.T) {
	m := msg(ServerHello, "abc")
	if !bytes.Equal(m.Raw, []byte{2, 0, 0, 3, 'a', 'b', 'c'}) {
		t.Fatalf("% x", m.Raw)
	}
	big := Message{Type: Certificate, Body: make([]byte, 0x01_02_03)}.Marshal()
	if !bytes.Equal(big[:4], []byte{11, 0x01, 0x02, 0x03}) {
		t.Fatalf("% x", big[:4])
	}
}

func TestHandshakeTypeNames(t *testing.T) {
	for typ, name := range map[HandshakeType]string{1: "ClientHello", 2: "ServerHello", 8: "EncryptedExtensions", 11: "Certificate", 15: "CertificateVerify", 20: "Finished", 254: "message_hash", 3: "handshake_type(3)"} {
		if typ.String() != name {
			t.Errorf("%d is %q, want %q", uint8(typ), typ, name)
		}
	}
	if !ClientHello.Known() || HandshakeType(3).Known() {
		t.Error("Known")
	}
	for typ, name := range map[HandshakeType]string{12: "ServerKeyExchange", 14: "ServerHelloDone", 16: "ClientKeyExchange"} {
		if typ.String() != name || !typ.Legacy() || typ.Known() {
			t.Errorf("%d: %q legacy=%v known=%v", uint8(typ), typ, typ.Legacy(), typ.Known())
		}
	}
}

func TestSplitMessages(t *testing.T) {
	a, b := msg(EncryptedExtensions, "xx"), msg(Finished, "yyyy")
	whole := append(a.Marshal(), b.Marshal()...)

	msgs, rest := SplitMessages(whole)
	if len(msgs) != 2 || len(rest) != 0 || msgs[0].Type != EncryptedExtensions || string(msgs[1].Body) != "yyyy" {
		t.Fatalf("%+v rest=%d", msgs, len(rest))
	}
	for cut := 0; cut < len(whole); cut++ {
		msgs, rest := SplitMessages(whole[:cut])
		done := 0
		for _, m := range msgs {
			done += len(m.Raw)
		}
		if done+len(rest) != cut {
			t.Fatalf("cut %d: %d bytes in messages, %d left over", cut, done, len(rest))
		}
	}
	// The messages are copies: changing the input must not change them.
	msgs, _ = SplitMessages(whole)
	whole[5] ^= 0xff
	if string(msgs[0].Body) != "xx" {
		t.Error("message aliases its input")
	}
}

func TestOneRecordCarryingSeveralMessages(t *testing.T) {
	a, b, c := msg(EncryptedExtensions, "ee"), msg(Certificate, "cert"), msg(Finished, "fin")
	flight := append(append(a.Marshal(), b.Marshal()...), c.Marshal()...)
	mr := NewMessageReader(NewReader(wireOf(flight)))
	for _, want := range []Message{a, b, c} {
		got, err := mr.Next()
		if err != nil {
			t.Fatal(err)
		}
		if got.Type != want.Type || !bytes.Equal(got.Body, want.Body) || !bytes.Equal(got.Raw, want.Raw) {
			t.Fatalf("got %v, want %v", got.Type, want.Type)
		}
	}
	if _, err := mr.Next(); err != io.EOF {
		t.Fatalf("after the last message: %v", err)
	}
}

func TestOneMessageAcrossManyRecords(t *testing.T) {
	m := msg(Certificate, string(bytes.Repeat([]byte("0123456789"), 50)))
	raw := m.Marshal()
	for _, size := range []int{1, 2, 3, 4, 5, 7, 100, len(raw) - 1} {
		var frags [][]byte
		for i := 0; i < len(raw); i += size {
			frags = append(frags, raw[i:min(i+size, len(raw))])
		}
		mr := NewMessageReader(NewReader(wireOf(frags...)))
		got, err := mr.Next()
		if err != nil {
			t.Fatalf("fragments of %d: %v", size, err)
		}
		if !bytes.Equal(got.Raw, raw) {
			t.Fatalf("fragments of %d: message changed", size)
		}
		if mr.Buffered() != 0 {
			t.Fatalf("%d bytes left buffered", mr.Buffered())
		}
	}
}

func TestMessageWriterCoalescesAndFragments(t *testing.T) {
	var rw recordingWriter
	wr := NewWriter(&rw)
	mw := NewMessageWriter(wr)

	if err := mw.Write(msg(EncryptedExtensions, "ee"), msg(Finished, "fin")); err != nil {
		t.Fatal(err)
	}
	if len(rw.calls) != 1 {
		t.Fatalf("%d records for a flight that fits in one", len(rw.calls))
	}

	rw.calls = nil
	big := msg(Certificate, string(make([]byte, 40000)))
	if err := mw.Write(big); err != nil {
		t.Fatal(err)
	}
	if len(rw.calls) != 3 {
		t.Fatalf("%d records for a 40000-byte message, want 3", len(rw.calls))
	}
	var wire []byte
	for _, c := range rw.calls {
		wire = append(wire, c...)
	}
	got, err := NewMessageReader(NewReader(bytes.NewReader(wire))).Next()
	if err != nil || !bytes.Equal(got.Raw, big.Raw) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestMessageWriterRefusesBodyTooLongForThreeBytes(t *testing.T) {
	var rw recordingWriter
	err := NewMessageWriter(NewWriter(&rw)).Write(Message{Type: Certificate, Body: make([]byte, 1<<24)})
	if err == nil || len(rw.calls) != 0 {
		t.Fatalf("a 2^24-byte body was written: %v", err)
	}
}

func TestEmptyHandshakeRecordIsRefused(t *testing.T) {
	_, err := NewMessageReader(NewReader(wireOf(nil))).Next()
	wantAlert(t, err, UnexpectedMessage)
}

func TestLengthIsCheckedFromTheHeader(t *testing.T) {
	// A header that claims a 1 MiB body, followed by only 10 bytes of it.
	// The reader must refuse at once, not wait for the rest to arrive.
	hdrAndSome := append([]byte{byte(Certificate), 0x10, 0x00, 0x00}, make([]byte, 10)...)
	mr := NewMessageReader(NewReader(wireOf(hdrAndSome)))
	_, err := mr.Next()
	wantAlert(t, err, IllegalParameter)

	mr = NewMessageReader(NewReader(wireOf(hdrAndSome[:4])))
	if _, err = mr.Next(); err == nil {
		t.Fatal("a bare header claiming 1 MiB was accepted")
	}
	wantAlert(t, err, IllegalParameter)
}

func TestMaxMessageBoundary(t *testing.T) {
	mr := NewMessageReader(NewReader(wireOf(msg(Certificate, string(make([]byte, 100))).Marshal())))
	mr.MaxMessage = 100
	if _, err := mr.Next(); err != nil {
		t.Fatalf("body of exactly MaxMessage: %v", err)
	}
	mr = NewMessageReader(NewReader(wireOf(msg(Certificate, string(make([]byte, 101))).Marshal())))
	mr.MaxMessage = 100
	_, err := mr.Next()
	wantAlert(t, err, IllegalParameter)
}

// The largest message the reader accepts still arrives, in full records.
func TestLargestAllowedMessageSpansRecords(t *testing.T) {
	m := msg(Certificate, string(make([]byte, DefaultMaxMessage)))
	var frags [][]byte
	raw := m.Marshal()
	for i := 0; i < len(raw); i += MaxPlaintext {
		frags = append(frags, raw[i:min(i+MaxPlaintext, len(raw))])
	}
	mr := NewMessageReader(NewReader(wireOf(frags...)))
	if _, err := mr.Next(); err != nil {
		t.Fatal(err)
	}
}

func TestAlertDuringHandshake(t *testing.T) {
	in := bytes.NewReader(Record{Alert, VersionTLS12, MarshalAlert(LevelFatal, HandshakeFailure)}.Marshal())
	_, err := NewMessageReader(NewReader(in)).Next()
	var a *AlertError
	if !errors.As(err, &a) || a.Description != HandshakeFailure || a.Closure() {
		t.Fatalf("%v", err)
	}

	in = bytes.NewReader(Record{Alert, VersionTLS12, []byte{2}}.Marshal())
	_, err = NewMessageReader(NewReader(in)).Next()
	wantAlert(t, err, DecodeError)
}

func TestApplicationDataDuringHandshake(t *testing.T) {
	in := bytes.NewReader(Record{ApplicationData, VersionTLS12, []byte("GET /")}.Marshal())
	_, err := NewMessageReader(NewReader(in)).Next()
	wantAlert(t, err, UnexpectedMessage)
}

func TestCompatChangeCipherSpec(t *testing.T) {
	ccs := Record{ChangeCipherSpec, VersionTLS12, []byte{1}}.Marshal()
	sh := msg(ServerHello, "sh")
	hs := Record{Handshake, VersionTLS12, sh.Marshal()}.Marshal()

	// Allowed and dropped when the reader has been told to expect it.
	mr := NewMessageReader(NewReader(bytes.NewReader(append(append([]byte(nil), ccs...), hs...))))
	mr.AllowCompatCCS = true
	if got, err := mr.Next(); err != nil || got.Type != ServerHello {
		t.Fatalf("%v %v", got.Type, err)
	}

	// Refused otherwise.
	mr = NewMessageReader(NewReader(bytes.NewReader(append(append([]byte(nil), ccs...), hs...))))
	_, err := mr.Next()
	wantAlert(t, err, UnexpectedMessage)

	// Refused if it is not the single byte 1, even when allowed.
	for _, frag := range [][]byte{{2}, {1, 1}, {}, {0}} {
		in := bytes.NewReader(Record{ChangeCipherSpec, VersionTLS12, frag}.Marshal())
		mr = NewMessageReader(NewReader(in))
		mr.AllowCompatCCS = true
		_, err = mr.Next()
		wantAlert(t, err, UnexpectedMessage)
	}

	// Refused in the middle of a fragmented message.
	raw := sh.Marshal()
	in := append(Record{Handshake, VersionTLS12, raw[:3]}.Marshal(), ccs...)
	mr = NewMessageReader(NewReader(bytes.NewReader(in)))
	mr.AllowCompatCCS = true
	_, err = mr.Next()
	wantAlert(t, err, UnexpectedMessage)
}

func TestMessageMayNotSpanAKeyChange(t *testing.T) {
	raw := msg(Finished, "0123456789").Marshal()
	mr := NewMessageReader(NewReader(wireOf(raw[:6])))
	if _, err := mr.Next(); err != io.ErrUnexpectedEOF {
		t.Fatalf("stream ended inside a message: %v, want io.ErrUnexpectedEOF", err)
	}
	wantAlert(t, mr.AtBoundary(), UnexpectedMessage)

	whole := msg(Finished, "x").Marshal()
	mr = NewMessageReader(NewReader(wireOf(whole)))
	if _, err := mr.Next(); err != nil {
		t.Fatal(err)
	}
	if err := mr.AtBoundary(); err != nil {
		t.Fatal(err)
	}
}

func TestRandomFlightsRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	types := []HandshakeType{ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished}
	for trial := 0; trial < 200; trial++ {
		var want []Message
		for i := rng.Intn(6) + 1; i > 0; i-- {
			body := make([]byte, rng.Intn(3000))
			rng.Read(body)
			want = append(want, Message{Type: types[rng.Intn(len(types))], Body: body})
		}
		var wire bytes.Buffer
		wr := NewWriter(&wire)
		wr.MaxFragment = rng.Intn(200) + 1
		mw := NewMessageWriter(wr)
		// Send the flight in two goes, so a message and a record boundary
		// do not line up.
		cut := rng.Intn(len(want) + 1)
		if err := mw.Write(want[:cut]...); err != nil {
			t.Fatal(err)
		}
		if err := mw.Write(want[cut:]...); err != nil {
			t.Fatal(err)
		}

		mr := NewMessageReader(NewReader(&wire))
		for i, w := range want {
			got, err := mr.Next()
			if err != nil {
				t.Fatalf("trial %d message %d: %v", trial, i, err)
			}
			if got.Type != w.Type || !bytes.Equal(got.Body, w.Body) || !bytes.Equal(got.Raw, w.Marshal()) {
				t.Fatalf("trial %d message %d differs", trial, i)
			}
		}
		if _, err := mr.Next(); err != io.EOF {
			t.Fatalf("trial %d: after the flight: %v", trial, err)
		}
	}
}
