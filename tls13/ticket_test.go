package tls13

import (
	"bytes"
	"testing"
	"time"
)

func mustTicketKey(t testing.TB) TicketKey {
	t.Helper()
	k, err := NewTicketKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testState() *sessionState {
	return &sessionState{
		Suite: TLSAES256GCMSHA384, PSK: bytes.Repeat([]byte{3}, 48), Created: time.Unix(1_800_000_000, 0), AgeAdd: 0xdeadbeef,
		ServerName: "example.test", ALPN: "h2", PeerCerts: [][]byte{{1, 2, 3}, bytes.Repeat([]byte{9}, 700)},
	}
}

func TestTicketRoundTrip(t *testing.T) {
	keys := []TicketKey{mustTicketKey(t)}
	for _, s := range []*sessionState{testState(), {Suite: TLSAES128GCMSHA256, PSK: make([]byte, 32), Created: time.Unix(1, 0)}} {
		ticket, err := sealTicket(keys, s)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := openTicket(keys, ticket)
		if !ok || !bytes.Equal(got.marshal(), s.marshal()) || !got.Created.Equal(s.Created) {
			t.Fatalf("%+v came back as %+v (%v)", s, got, ok)
		}
	}
	a, _ := sealTicket(keys, testState())
	b, _ := sealTicket(keys, testState())
	if bytes.Equal(a, b) {
		t.Error("two tickets of the same state are identical: the nonce is not fresh")
	}
}

// Any byte of a ticket changed, or any cut, and it does not open.
func TestATamperedTicketDoesNotOpen(t *testing.T) {
	keys := []TicketKey{mustTicketKey(t)}
	ticket, _ := sealTicket(keys, testState())
	for i := range ticket {
		bad := append([]byte(nil), ticket...)
		bad[i] ^= 1
		if _, ok := openTicket(keys, bad); ok {
			t.Fatalf("a ticket with byte %d changed opened", i)
		}
	}
	for n := 0; n < len(ticket); n++ {
		if _, ok := openTicket(keys, ticket[:n]); ok {
			t.Fatalf("a ticket cut to %d bytes opened", n)
		}
	}
	if _, ok := openTicket(keys, append(append([]byte(nil), ticket...), 0)); ok {
		t.Error("a ticket with a byte added opened")
	}
}

// The first key seals, every key opens: a rotation keeps old tickets good
// until their key is dropped.
func TestTicketKeyRotation(t *testing.T) {
	oldKey, newKey := mustTicketKey(t), mustTicketKey(t)
	old, _ := sealTicket([]TicketKey{oldKey}, testState())
	if _, ok := openTicket([]TicketKey{newKey, oldKey}, old); !ok {
		t.Error("a ticket of the old key does not open while the old key is kept")
	}
	if _, ok := openTicket([]TicketKey{newKey}, old); ok {
		t.Error("a ticket of a dropped key opened")
	}
	fresh, _ := sealTicket([]TicketKey{newKey, oldKey}, testState())
	if _, ok := openTicket([]TicketKey{newKey}, fresh); !ok {
		t.Error("a ticket of the new key does not open")
	}
	if _, ok := openTicket([]TicketKey{oldKey}, fresh); ok {
		t.Error("the new key's ticket opened under the old key alone")
	}
	if _, err := sealTicket(nil, testState()); err == nil {
		t.Error("a ticket was sealed with no key")
	}
}

// The state inside a ticket is read strictly: anything cut, anything left over.
func TestSessionStateIsParsedStrictly(t *testing.T) {
	good := testState().marshal()
	if _, err := parseSessionState(good); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := parseSessionState(good[:n]); err == nil {
			t.Fatalf("a state cut to %d bytes parsed", n)
		}
	}
	if _, err := parseSessionState(append(append([]byte(nil), good...), 0)); err == nil {
		t.Error("a state with a byte left over parsed")
	}
	bad := append([]byte(nil), good...)
	bad[0] = 9
	if _, err := parseSessionState(bad); err == nil {
		t.Error("an unknown version parsed")
	}
}

func FuzzSessionState(f *testing.F) {
	f.Add(testState().marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := parseSessionState(b)
		if err != nil {
			return
		}
		if !bytes.Equal(s.marshal(), b) {
			t.Fatalf("a state that parsed does not marshal back to its bytes:\n%x\n%x", b, s.marshal())
		}
	})
}

func FuzzOpenTicket(f *testing.F) {
	keys := []TicketKey{{1}}
	ticket, _ := sealTicket(keys, testState())
	f.Add(ticket)
	f.Fuzz(func(t *testing.T, b []byte) { openTicket(keys, b) })
}

func TestMemorySessionCache(t *testing.T) {
	c := NewSessionCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	if c.Get("a") != nil {
		t.Fatal("a session from nothing")
	}
	for i := 0; i < 12; i++ {
		c.Put("a", &Session{Ticket: []byte{byte(i)}, Created: now, Lifetime: time.Hour})
	}
	if c.Len("a") != maxSessionsPerKey {
		t.Errorf("%d kept, want %d", c.Len("a"), maxSessionsPerKey)
	}
	if s := c.Get("a"); s == nil || s.Ticket[0] != 11 {
		t.Errorf("the newest was not handed out first: %+v", s)
	}
	c.Put("b", &Session{Ticket: []byte{1}, Created: now, Lifetime: time.Minute})
	now = now.Add(2 * time.Minute)
	if c.Get("b") != nil {
		t.Error("an expired session was handed out")
	}
	c.Put("c", &Session{Ticket: []byte{1}, Created: now, Lifetime: 30 * 24 * time.Hour})
	now = now.Add(8 * 24 * time.Hour)
	if c.Get("c") != nil {
		t.Error("a ticket was kept past the seven days the RFC allows")
	}
}
