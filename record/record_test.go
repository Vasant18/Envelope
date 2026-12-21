package record

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func wantAlert(t *testing.T, err error, want AlertDescription) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not a *Error", err)
	}
	if e.Alert != want {
		t.Fatalf("alert %s, want %s (%v)", e.Alert, want, err)
	}
}

func hdr(typ ContentType, version uint16, n int) []byte {
	return []byte{byte(typ), byte(version >> 8), byte(version), byte(n >> 8), byte(n)}
}

func TestHeaderLayout(t *testing.T) {
	got := Record{Handshake, VersionTLS10, []byte{1, 2, 3}}.Marshal()
	want := []byte{0x16, 0x03, 0x01, 0x00, 0x03, 1, 2, 3}
	if !bytes.Equal(got, want) {
		t.Fatalf("got % x, want % x", got, want)
	}
	// The record in the chat's example: encrypted application data.
	got = Record{ApplicationData, VersionTLS12, make([]byte, 0x0123)}.Marshal()
	if !bytes.Equal(got[:5], []byte{0x17, 0x03, 0x03, 0x01, 0x23}) {
		t.Fatalf("header % x", got[:5])
	}
}

func TestContentTypeNames(t *testing.T) {
	for typ, name := range map[ContentType]string{20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data", 24: "content_type(24)"} {
		if typ.String() != name {
			t.Errorf("%d is %q, want %q", typ, typ, name)
		}
	}
	for _, typ := range []ContentType{0, 19, 24, 255} {
		if typ.Valid() {
			t.Errorf("type %d valid", typ)
		}
	}
}

func TestReaderReadsRecordsBackToBack(t *testing.T) {
	var in []byte
	in = append(in, Record{Handshake, VersionTLS10, []byte("hello")}.Marshal()...)
	in = append(in, Record{ChangeCipherSpec, VersionTLS12, []byte{1}}.Marshal()...)
	in = append(in, Record{ApplicationData, VersionTLS12, bytes.Repeat([]byte{9}, 300)}.Marshal()...)
	rd := NewReader(bytes.NewReader(in))

	want := []struct {
		typ ContentType
		ver uint16
		n   int
	}{{Handshake, VersionTLS10, 5}, {ChangeCipherSpec, VersionTLS12, 1}, {ApplicationData, VersionTLS12, 300}}
	for i, w := range want {
		rec, err := rd.Read()
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if rec.Type != w.typ || rec.Version != w.ver || len(rec.Fragment) != w.n {
			t.Fatalf("record %d: %v %#x %d", i, rec.Type, rec.Version, len(rec.Fragment))
		}
	}
	if _, err := rd.Read(); err != io.EOF {
		t.Fatalf("end of stream: %v, want io.EOF", err)
	}
}

func TestReaderTruncation(t *testing.T) {
	full := Record{Handshake, VersionTLS12, []byte("0123456789")}.Marshal()
	for cut := 1; cut < len(full); cut++ {
		_, err := NewReader(bytes.NewReader(full[:cut])).Read()
		if err != io.ErrUnexpectedEOF {
			t.Fatalf("cut at %d: %v, want io.ErrUnexpectedEOF", cut, err)
		}
	}
	// A body that never starts is still a truncation, not a clean end.
	_, err := NewReader(bytes.NewReader(hdr(Handshake, VersionTLS12, 10))).Read()
	if err != io.ErrUnexpectedEOF {
		t.Fatalf("header only: %v, want io.ErrUnexpectedEOF", err)
	}
}

// The length is checked from the header alone: the stream below ends right
// after the header, so a reader that tried to read the body would report a
// truncation instead of an overflow.
func TestOversizeIsRefusedBeforeReadingTheBody(t *testing.T) {
	rd := NewReader(bytes.NewReader(hdr(ApplicationData, VersionTLS12, MaxCiphertext+1)))
	_, err := rd.Read()
	wantAlert(t, err, RecordOverflow)
}

func TestLimitDependsOnProtection(t *testing.T) {
	big := Record{ApplicationData, VersionTLS12, make([]byte, MaxPlaintext+1)}.Marshal()

	plain := NewReader(bytes.NewReader(big))
	plain.Limit = MaxPlaintext
	_, err := plain.Read()
	wantAlert(t, err, RecordOverflow)

	protected := NewReader(bytes.NewReader(big))
	if _, err := protected.Read(); err != nil {
		t.Fatalf("protected record of %d bytes: %v", MaxPlaintext+1, err)
	}

	edge := NewReader(bytes.NewReader(Record{Handshake, VersionTLS12, make([]byte, MaxPlaintext)}.Marshal()))
	edge.Limit = MaxPlaintext
	if _, err := edge.Read(); err != nil {
		t.Fatalf("plaintext record of exactly %d bytes: %v", MaxPlaintext, err)
	}
}

func TestUnknownContentType(t *testing.T) {
	good := Record{Handshake, VersionTLS12, []byte{1}}.Marshal()
	for _, typ := range []ContentType{0, 19, 24, 25, 0xff} {
		in := append(good[:len(good):len(good)], hdr(typ, VersionTLS12, 0)...)
		rd := NewReader(bytes.NewReader(in))
		if _, err := rd.Read(); err != nil {
			t.Fatal(err)
		}
		_, err := rd.Read()
		wantAlert(t, err, UnexpectedMessage)
	}
}

func TestVersionOnlyTheMajorByteMatters(t *testing.T) {
	for _, v := range []uint16{0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x03ff} {
		in := append(hdr(Handshake, v, 1), 0)
		rec, err := NewReader(bytes.NewReader(in)).Read()
		if err != nil || rec.Version != v {
			t.Errorf("version %#04x: %v", v, err)
		}
	}
	good := Record{Handshake, VersionTLS12, []byte{1}}.Marshal()
	for _, v := range []uint16{0x0000, 0x0200, 0x0400, 0xfefd} {
		in := append(good[:len(good):len(good)], hdr(Handshake, v, 0)...)
		rd := NewReader(bytes.NewReader(in))
		rd.Read()
		_, err := rd.Read()
		wantAlert(t, err, ProtocolVersion)
	}
}

func TestFirstRecordThatIsNotTLS(t *testing.T) {
	for _, in := range []string{"GET / HTTP/1.1\r\n", "POST /login HTTP/1.1\r\n", "HEAD / HTTP/1.0", "PUT /x HTTP/1.1", "OPTIONS * HTTP/1.1", "CONNECT a:443 HTTP/1.1"} {
		_, err := NewReader(bytes.NewReader([]byte(in))).Read()
		if err != ErrPlainHTTP {
			t.Errorf("%q: %v, want ErrPlainHTTP", in, err)
		}
	}
	// An SSLv2-style ClientHello starts with 0x80, and a TLS-looking byte
	// with a bad major version is not TLS either.
	for _, in := range [][]byte{{0x80, 0x2e, 0x01, 0x03, 0x01}, {0x16, 0x02, 0x00, 0x00, 0x01, 0x00}, {0x00, 0x00, 0x00, 0x00, 0x00}} {
		_, err := NewReader(bytes.NewReader(in)).Read()
		if err != ErrNotTLS {
			t.Errorf("% x: %v, want ErrNotTLS", in, err)
		}
	}

	// Only the first record gets that treatment: later, a bad header is an
	// error to answer with an alert.
	in := append(Record{Handshake, VersionTLS12, []byte{1}}.Marshal(), []byte("GET / HTTP/1.1")...)
	rd := NewReader(bytes.NewReader(in))
	rd.Read()
	_, err := rd.Read()
	wantAlert(t, err, UnexpectedMessage)
}

type recordingWriter struct{ calls [][]byte }

func (r *recordingWriter) Write(p []byte) (int, error) {
	r.calls = append(r.calls, append([]byte(nil), p...))
	return len(p), nil
}

func TestWriterSplitsAtTheLimit(t *testing.T) {
	var rw recordingWriter
	wr := NewWriter(&rw)
	payload := make([]byte, 40000)
	for i := range payload {
		payload[i] = byte(i)
	}
	n, err := wr.Write(ApplicationData, payload)
	if err != nil || n != len(payload) {
		t.Fatalf("wrote %d, %v", n, err)
	}
	var sizes []int
	var got []byte
	for _, c := range rw.calls {
		if c[0] != 23 || c[1] != 3 || c[2] != 3 {
			t.Fatalf("header % x", c[:5])
		}
		sizes = append(sizes, len(c)-HeaderLen)
		got = append(got, c[HeaderLen:]...)
	}
	if len(sizes) != 3 || sizes[0] != 16384 || sizes[1] != 16384 || sizes[2] != 7232 {
		t.Fatalf("record sizes %v, want [16384 16384 7232]", sizes)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload changed in transit")
	}
	if len(rw.calls) != 3 {
		t.Fatalf("%d writes for 3 records: a header went out alone", len(rw.calls))
	}
}

func TestWriterRules(t *testing.T) {
	var rw recordingWriter
	wr := NewWriter(&rw)
	for _, typ := range []ContentType{Handshake, Alert, ChangeCipherSpec, ApplicationData} {
		if n, err := wr.Write(typ, nil); n != 0 || err != nil {
			t.Fatalf("empty %v: %d, %v", typ, n, err)
		}
	}
	if len(rw.calls) != 0 {
		t.Fatal("an empty payload wrote a record")
	}
	if _, err := wr.Write(24, []byte{1}); err == nil {
		t.Error("wrote content type 24")
	}
	for _, bad := range []int{0, -1, MaxPlaintext + 1} {
		wr.MaxFragment = bad
		if _, err := wr.Write(Handshake, []byte{1}); err == nil {
			t.Errorf("MaxFragment %d accepted", bad)
		}
	}
	wr.MaxFragment = MaxPlaintext
	wr.Version = VersionTLS10
	wr.Write(Handshake, []byte{1})
	if !bytes.Equal(rw.calls[0][:3], []byte{0x16, 0x03, 0x01}) {
		t.Errorf("header % x, want the first-ClientHello version", rw.calls[0][:3])
	}
}

func TestWriterBufferIsReused(t *testing.T) {
	var rw recordingWriter
	wr := NewWriter(&rw)
	wr.Write(ApplicationData, bytes.Repeat([]byte{1}, 100))
	first := &wr.buf[0]
	wr.Write(ApplicationData, bytes.Repeat([]byte{2}, 50))
	if &wr.buf[0] != first {
		t.Error("the buffer was reallocated for a smaller record")
	}
	// The underlying writer must have been given a copy it may keep.
	if rw.calls[0][HeaderLen] != 1 || rw.calls[1][HeaderLen] != 2 {
		t.Error("earlier record overwritten")
	}
}

func TestReaderReassemblesWhatWriterSplit(t *testing.T) {
	var wire bytes.Buffer
	wr := NewWriter(&wire)
	wr.MaxFragment = 1000
	payload := bytes.Repeat([]byte("0123456789"), 777)
	wr.Write(Handshake, payload)

	rd := NewReader(&wire)
	var got []byte
	records := 0
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(rec.Fragment) > 1000 {
			t.Fatalf("fragment of %d bytes", len(rec.Fragment))
		}
		got = append(got, rec.Fragment...)
		records++
	}
	if records != 8 || !bytes.Equal(got, payload) {
		t.Fatalf("%d records, payload equal: %v", records, bytes.Equal(got, payload))
	}
}

// A reader fed one byte at a time must still work: TCP may split a record
// anywhere.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) { return o.r.Read(p[:min(1, len(p))]) }

func TestReaderSurvivesTCPSegmentation(t *testing.T) {
	in := Record{Handshake, VersionTLS12, bytes.Repeat([]byte{7}, 500)}.Marshal()
	rec, err := NewReader(oneByteReader{bytes.NewReader(in)}).Read()
	if err != nil || len(rec.Fragment) != 500 {
		t.Fatalf("%d bytes, %v", len(rec.Fragment), err)
	}
}
