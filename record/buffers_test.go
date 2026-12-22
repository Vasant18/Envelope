package record

import (
	"bytes"
	"math/rand"
	"testing"
)

// SealAppend writes the same record Seal builds, after whatever dst already holds.
func TestSealAppendMatchesSeal(t *testing.T) {
	rnd := rand.New(rand.NewSource(3))
	a, _ := pair(t)
	b, _ := pair(t)
	prefix := []byte("already here")
	for i := 0; i < 300; i++ {
		content := make([]byte, rnd.Intn(2000))
		rnd.Read(content)
		pad := rnd.Intn(40)
		typ := []ContentType{Handshake, ApplicationData, Alert}[rnd.Intn(3)]
		rec, err := a.Seal(typ, content, pad)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := b.SealAppend(append([]byte(nil), prefix...), typ, content, pad)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(wire, prefix) || !bytes.Equal(wire[len(prefix):], rec.Marshal()) {
			t.Fatalf("record %d differs", i)
		}
	}
}

// Open leaves the record as it was; OpenInPlace uses its space for the content.
func TestOpenLeavesTheRecordAndOpenInPlaceReusesIt(t *testing.T) {
	send, recv := pair(t)
	rec, _ := send.Seal(ApplicationData, []byte("a secret in a record"), 3)
	before := bytes.Clone(rec.Fragment)
	typ, content, err := recv.Open(rec)
	if err != nil || typ != ApplicationData || string(content) != "a secret in a record" || !bytes.Equal(rec.Fragment, before) {
		t.Fatalf("%v %v %q, fragment changed: %v", typ, err, content, !bytes.Equal(rec.Fragment, before))
	}

	send2, recv2 := pair(t)
	rec2, _ := send2.Seal(ApplicationData, []byte("a secret in a record"), 3)
	typ, content, err = recv2.OpenInPlace(rec2)
	if err != nil || typ != ApplicationData || string(content) != "a secret in a record" {
		t.Fatalf("%v %v %q", typ, err, content)
	}
	if &content[0] != &rec2.Fragment[0] {
		t.Error("the content is not in the fragment's own space")
	}
}

// With a buffer that has room, sealing and opening allocate nothing: the property
// the throughput of the record layer rests on.
func TestRecordProtectionDoesNotAllocate(t *testing.T) {
	send, recv := pair(t)
	content := make([]byte, 16<<10)
	buf := make([]byte, 0, HeaderLen+len(content)+64)
	var err error
	if n := testing.AllocsPerRun(50, func() {
		if buf, err = send.SealAppend(buf[:0], ApplicationData, content, 0); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("SealAppend allocates %v times per record", n)
	}
	send, recv = pair(t)
	frag := make([]byte, 0, len(content)+64)
	if n := testing.AllocsPerRun(50, func() {
		w, _ := send.SealAppend(buf[:0], ApplicationData, content, 0)
		frag = append(frag[:0], w[HeaderLen:]...)
		if _, _, err := recv.OpenInPlace(Record{Type: ApplicationData, Version: VersionTLS12, Fragment: frag}); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("a seal and an in-place open allocate %v times per record", n)
	}
}

// A reader that reuses its buffer hands out fragments that are good until the next
// Read; the default hands out fragments that stay good.
func TestReaderReuse(t *testing.T) {
	wire := append(Record{Type: ApplicationData, Version: VersionTLS12, Fragment: []byte("first one!")}.Marshal(),
		Record{Type: ApplicationData, Version: VersionTLS12, Fragment: []byte("second one")}.Marshal()...)
	for _, reuse := range []bool{false, true} {
		rd := NewReader(bytes.NewReader(wire))
		rd.Reuse = reuse
		a, err := rd.Read()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rd.Read(); err != nil {
			t.Fatal(err)
		}
		kept := string(a.Fragment) == "first one!"
		if kept == reuse {
			t.Errorf("Reuse=%v: the first fragment after the second Read is %q", reuse, a.Fragment)
		}
	}
}
