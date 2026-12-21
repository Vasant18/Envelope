package record

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// stutter hands out a stream a few bytes at a time and, between some of the
// reads, fails with a timeout that delivers nothing: a connection whose
// deadline passes now and then.
type stutter struct {
	data     []byte
	rnd      *rand.Rand
	timeouts int
}

func (s *stutter) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	if s.rnd.Intn(3) == 0 {
		s.timeouts++
		return 0, timeoutErr{}
	}
	n := min(1+s.rnd.Intn(7), len(p), len(s.data))
	copy(p, s.data[:n])
	s.data = s.data[n:]
	return n, nil
}

// A read that times out in the middle of a header or a body, tried again,
// gives the same records as a read that never timed out: no byte is lost and
// none is read twice.
func TestReaderResumesAfterATimeout(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	var wire []byte
	var want []Record
	for i := 0; i < 60; i++ {
		frag := make([]byte, rnd.Intn(300))
		rnd.Read(frag)
		rec := Record{Type: ContentType([]ContentType{Handshake, Alert, ApplicationData}[rnd.Intn(3)]), Version: VersionTLS12, Fragment: frag}
		wire = append(wire, rec.Marshal()...)
		want = append(want, rec)
	}
	for round := 0; round < 20; round++ {
		s := &stutter{data: wire, rnd: rand.New(rand.NewSource(int64(round)))}
		rd := NewReader(s)
		var got []Record
		for {
			rec, err := rd.Read()
			if err == io.EOF {
				break
			}
			var ne interface{ Timeout() bool }
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
			got = append(got, rec)
		}
		if len(got) != len(want) {
			t.Fatalf("round %d: %d records, want %d", round, len(got), len(want))
		}
		for i := range want {
			if got[i].Type != want[i].Type || !bytes.Equal(got[i].Fragment, want[i].Fragment) {
				t.Fatalf("round %d: record %d differs", round, i)
			}
		}
		if s.timeouts == 0 {
			t.Fatal("no timeout was injected")
		}
	}
}

func TestReaderEndsReportedAsBefore(t *testing.T) {
	rec := Record{Type: ApplicationData, Version: VersionTLS12, Fragment: []byte("0123456789")}.Marshal()
	for cut := 0; cut <= len(rec); cut++ {
		rd := NewReader(bytes.NewReader(rec[:cut]))
		_, err := rd.Read()
		switch {
		case cut == len(rec) && err != nil:
			t.Errorf("a whole record: %v", err)
		case cut == 0 && err != io.EOF:
			t.Errorf("a clean end: %v", err)
		case cut > 0 && cut < len(rec) && err != io.ErrUnexpectedEOF:
			t.Errorf("cut at %d of %d: %v, want io.ErrUnexpectedEOF", cut, len(rec), err)
		}
	}
}

// A reader that has refused a header does not carry half of it into the next read.
func TestReaderStateAfterAHeaderFault(t *testing.T) {
	bad := []byte{23, 3, 3, 0x41, 0x01} // 16641 bytes: over the limit
	good := Record{Type: Alert, Version: VersionTLS12, Fragment: []byte{1, 0}}.Marshal()
	rd := NewReader(bytes.NewReader(append(bad, good...)))
	if _, err := rd.Read(); err == nil {
		t.Fatal("an oversized record was accepted")
	}
	rec, err := rd.Read()
	if err != nil || rec.Type != Alert {
		t.Fatalf("%v %+v", err, rec)
	}
}
