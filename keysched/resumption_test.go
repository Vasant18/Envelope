package keysched

import (
	"bytes"
	"testing"

	"github.com/Vasant18/Envelope/internal/rfc8448"
)

// RFC 8448 section 4 resumes the handshake of section 3 with its ticket. The
// ticket's PSK comes from the first handshake's resumption master secret and
// the ticket's nonce; the binder proves the client holds it.
func TestPSKFromTheTicketOfRFC8448(t *testing.T) {
	first, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	second, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	suite := AES128GCMSHA256

	// The NewSessionTicket message: lifetime(4) age_add(4) nonce(1+n) ticket(2+n) extensions.
	body := first.NewSessionTicket[4:]
	nonceLen := int(body[8])
	nonce := body[9 : 9+nonceLen]
	psk, err := ResumptionPSK(suite, first.ResumptionMaster.Expanded, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(psk, second.PSK) || !bytes.Equal(psk, first.ResumptionSecret.Expanded) {
		t.Errorf("PSK %x, want %x", psk, []byte(second.PSK))
	}
}

func TestBinderOfRFC8448(t *testing.T) {
	tr, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	suite := AES128GCMSHA256

	// The early secret of a schedule that starts from the PSK.
	if early := NewSchedule(suite, tr.PSK).EarlySecret(); !bytes.Equal(early, tr.EarlySecret) {
		t.Errorf("early secret %x, want %x", early, []byte(tr.EarlySecret))
	}
	// The binder key, then the finished key made from it.
	bk, err := BinderKey(suite, tr.PSK)
	if err != nil || !bytes.Equal(bk, tr.BinderPRK) {
		t.Fatalf("binder key %x (%v), want %x", bk, err, []byte(tr.BinderPRK))
	}
	fk, err := FinishedKey(suite, bk)
	if err != nil || !bytes.Equal(fk, tr.BinderFinishedKey) {
		t.Errorf("finished key %x (%v)", fk, err)
	}
	// The hash of the ClientHello without its binder list, then the binder.
	tx := NewTranscript(suite)
	tx.Add(tr.ClientHelloPrefix)
	if !bytes.Equal(tx.Sum(), tr.BinderHash) {
		t.Errorf("hash of the truncated hello %x, want %x", tx.Sum(), []byte(tr.BinderHash))
	}
	binder, err := Binder(suite, bk, tx.Sum())
	if err != nil || !bytes.Equal(binder, tr.Binder) {
		t.Errorf("binder %x (%v), want %x", binder, err, []byte(tr.Binder))
	}
	// The binder is the last 32 bytes of the full hello, after a 1-byte length
	// and a 2-byte list length.
	if !bytes.HasSuffix(tr.ClientHello, tr.Binder) || !bytes.HasPrefix(tr.ClientHello, tr.ClientHelloPrefix) || len(tr.ClientHello) != len(tr.ClientHelloPrefix)+2+1+32 {
		t.Error("the full ClientHello is not the prefix followed by the binder list")
	}
	// A changed hello gives another binder.
	other := append([]byte(nil), tr.ClientHelloPrefix...)
	other[40] ^= 1
	tx2 := NewTranscript(suite)
	tx2.Add(other)
	if b2, _ := Binder(suite, bk, tx2.Sum()); bytes.Equal(b2, tr.Binder) {
		t.Error("a changed hello gave the same binder")
	}
}

// The schedule from the PSK, through the handshake secret, to the traffic
// secrets of the resumed handshake.
func TestResumedScheduleOfRFC8448(t *testing.T) {
	tr, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	suite := AES128GCMSHA256
	sched := NewSchedule(suite, tr.PSK)
	if err := sched.ExtractHandshake(tr.HandshakeSecretIKM); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sched.Secret(), tr.HandshakeSecret) {
		t.Errorf("handshake secret %x, want %x", sched.Secret(), []byte(tr.HandshakeSecret))
	}
	tx := NewTranscript(suite)
	tx.Add(tr.ClientHello)
	tx.Add(tr.ServerHello)
	if !bytes.Equal(tx.Sum(), tr.ClientHandshakeTraffic.Hash) {
		t.Fatalf("transcript hash %x, want %x", tx.Sum(), []byte(tr.ClientHandshakeTraffic.Hash))
	}
	c, s, err := sched.HandshakeTraffic(tx.Sum())
	if err != nil || !bytes.Equal(c, tr.ClientHandshakeTraffic.Expanded) || !bytes.Equal(s, tr.ServerHandshakeTraffic.Expanded) {
		t.Errorf("handshake traffic secrets %x %x (%v)", c, s, err)
	}
	if err := sched.ExtractMaster(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sched.Secret(), tr.MasterSecret) {
		t.Errorf("master secret %x", sched.Secret())
	}
	// Through the server's Finished.
	tx.Add(tr.EncryptedExtensions)
	tx.Add(tr.ServerFinished)
	ca, sa, err := sched.ApplicationTraffic(tx.Sum())
	if err != nil || !bytes.Equal(ca, tr.ClientApplicationTraffic.Expanded) || !bytes.Equal(sa, tr.ServerApplicationTraffic.Expanded) {
		t.Errorf("application traffic secrets %x %x (%v)", ca, sa, err)
	}
}

func TestTranscriptCloneGoesItsOwnWay(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1302, 0x1303} {
		s, _ := SuiteByID(id)
		tx := NewTranscript(s)
		tx.Add([]byte("one"))
		clone := tx.Clone()
		clone.Add([]byte("two"))
		if bytes.Equal(clone.Sum(), tx.Sum()) {
			t.Errorf("%s: the clone's addition changed nothing", s.Name)
		}
		plain := NewTranscript(s)
		plain.Add([]byte("one"))
		if !bytes.Equal(tx.Sum(), plain.Sum()) {
			t.Errorf("%s: the original was changed by its clone", s.Name)
		}
		both := NewTranscript(s)
		both.Add([]byte("one"))
		both.Add([]byte("two"))
		if !bytes.Equal(clone.Sum(), both.Sum()) {
			t.Errorf("%s: the clone is not the transcript plus its addition", s.Name)
		}
	}
}
