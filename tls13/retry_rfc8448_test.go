package tls13

import (
	"bytes"
	"testing"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

func hrrTrace(t *testing.T) (tr *rfc8448.HRRTrace, ch1, ch2 *handshake.ClientHello, hrr, sh *handshake.ServerHello) {
	t.Helper()
	tr, err := rfc8448.LoadHRR()
	if err != nil {
		t.Fatal(err)
	}
	body := func(m []byte) []byte { return m[record.MessageHeaderLen:] }
	if ch1, err = handshake.ParseClientHello(body(tr.ClientHello1)); err != nil {
		t.Fatal(err)
	}
	if ch2, err = handshake.ParseClientHello(body(tr.ClientHello2)); err != nil {
		t.Fatal(err)
	}
	if hrr, err = handshake.ParseServerHello(body(tr.HelloRetryRequest)); err != nil {
		t.Fatal(err)
	}
	if sh, err = handshake.ParseServerHello(body(tr.ServerHello)); err != nil {
		t.Fatal(err)
	}
	return
}

// RFC 8448 section 5: the messages parse and re-encode to the printed bytes,
// and the request is what it should be.
func TestHelloRetryRequestMessagesOfRFC8448(t *testing.T) {
	tr, ch1, ch2, hrr, sh := hrrTrace(t)
	for name, c := range map[string]struct {
		got  func() ([]byte, error)
		want []byte
	}{
		"ClientHello 1": {func() ([]byte, error) { m, err := ch1.Message(); return m.Raw, err }, tr.ClientHello1},
		"ClientHello 2": {func() ([]byte, error) { m, err := ch2.Message(); return m.Raw, err }, tr.ClientHello2},
		"the request":   {func() ([]byte, error) { m, err := hrr.Message(); return m.Raw, err }, tr.HelloRetryRequest},
		"ServerHello":   {func() ([]byte, error) { m, err := sh.Message(); return m.Raw, err }, tr.ServerHello},
	} {
		if got, err := c.got(); err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s did not round trip: %v", name, err)
		}
	}
	if !hrr.IsHelloRetryRequest() || hrr.SelectedGroup != handshake.GroupSecp256r1 || len(hrr.Cookie) != 114 || hrr.CipherSuite != TLSAES128GCMSHA256 {
		t.Errorf("the request: group %#04x, %d cookie bytes, suite %#04x", hrr.SelectedGroup, len(hrr.Cookie), hrr.CipherSuite)
	}
	if sh.IsHelloRetryRequest() || sh.KeyShare == nil || sh.KeyShare.Group != handshake.GroupSecp256r1 {
		t.Errorf("the second ServerHello: %+v", sh)
	}
	if len(ch1.KeyShares) != 1 || ch1.KeyShares[0].Group != handshake.GroupX25519 || len(ch2.KeyShares) != 1 || ch2.KeyShares[0].Group != handshake.GroupSecp256r1 {
		t.Error("the two ClientHellos do not carry the shares the RFC describes")
	}
}

// The RFC's second ClientHello is what a server must accept after sending its
// request, and a changed one is refused.
func TestSecondClientHelloOfRFC8448IsAccepted(t *testing.T) {
	_, ch1, ch2, hrr, _ := hrrTrace(t)
	if err := checkRetriedHello(ch1, ch2, handshake.GroupSecp256r1, hrr.Cookie); err != nil {
		t.Fatal(err)
	}
	// Without the cookie it would have sent, the same hello is refused, and so
	// is a hello that echoes a different one.
	if err := checkRetriedHello(ch1, ch2, handshake.GroupSecp256r1, nil); err == nil {
		t.Error("an unsolicited cookie was accepted")
	}
	other := append([]byte(nil), hrr.Cookie...)
	other[0] ^= 1
	if err := checkRetriedHello(ch1, ch2, handshake.GroupSecp256r1, other); err == nil {
		t.Error("a cookie other than the one sent was accepted")
	}
	if err := checkRetriedHello(ch1, ch2, handshake.GroupX25519, hrr.Cookie); err == nil {
		t.Error("a key share for the wrong group was accepted")
	}
}

// The key schedule after a HelloRetryRequest: the P-256 secret, and the
// handshake traffic secrets from the transcript with message_hash in the
// first ClientHello's place, as the RFC prints them. Both sides of the code
// that does this (the server's and the client's) are checked.
func TestKeyScheduleAfterAHelloRetryRequestMatchesRFC8448(t *testing.T) {
	tr, _, ch2, hrr, sh := hrrTrace(t)

	priv, err := curves[handshake.GroupSecp256r1].NewPrivateKey(tr.ClientP256Private)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), tr.ClientP256Public) {
		t.Fatal("the RFC's client P-256 key is not what it says")
	}
	secret, err := agree(handshake.GroupSecp256r1, priv, sh.KeyShare.Data)
	if err != nil || !bytes.Equal(secret, tr.HandshakeSecretIKM) {
		t.Fatalf("the shared secret %x (%v), want %x", secret, err, []byte(tr.HandshakeSecretIKM))
	}

	suite, _ := keysched.SuiteByID(TLSAES128GCMSHA256)
	check := func(name string, keys *HandshakeKeys) {
		t.Helper()
		if !bytes.Equal(keys.Transcript.Sum(), tr.ClientHandshakeTraffic.Hash) {
			t.Errorf("%s: transcript hash %x, want %x", name, keys.Transcript.Sum(), []byte(tr.ClientHandshakeTraffic.Hash))
		}
		if !bytes.Equal(keys.ClientSecret, tr.ClientHandshakeTraffic.Expanded) || !bytes.Equal(keys.ServerSecret, tr.ServerHandshakeTraffic.Expanded) {
			t.Errorf("%s: handshake secrets %x and %x", name, keys.ClientSecret, keys.ServerSecret)
		}
	}

	// The server's way: a transcript it built as it went.
	tx := keysched.NewTranscript(suite)
	tx.Add(tr.ClientHello1)
	tx.ReplaceWithMessageHash()
	tx.Add(tr.HelloRetryRequest)
	tx.Add(tr.ClientHello2)
	keys, err := deriveHandshakeKeysFrom(suite, secret, tx, tr.ServerHello)
	if err != nil {
		t.Fatal(err)
	}
	check("the server's schedule", keys)

	// The client's way: a client that has been through the request.
	cl := &Client{Hello: ch2, suites: ch2.CipherSuites, group: handshake.GroupSecp256r1, priv: priv, raw: tr.ClientHello2,
		retried: true, firstRaw: tr.ClientHello1, hrrRaw: tr.HelloRetryRequest, hrrSuite: hrr.CipherSuite}
	kx, err := cl.ProcessServerHello(sh)
	if err != nil {
		t.Fatal(err)
	}
	check("the client's schedule", kx.Keys)

	// Without the replacement the transcript, and so every key, differs.
	plain := keysched.NewTranscript(suite)
	for _, m := range [][]byte{tr.ClientHello1, tr.HelloRetryRequest, tr.ClientHello2} {
		plain.Add(m)
	}
	wrong, _ := deriveHandshakeKeysFrom(suite, secret, plain, tr.ServerHello)
	if bytes.Equal(wrong.ClientSecret, tr.ClientHandshakeTraffic.Expanded) {
		t.Error("the transcript without message_hash gives the RFC's keys")
	}
}

// The RFC's request, answered by our client: it is accepted, and the second
// hello is the first with the new share and the cookie echoed.
func TestClientAnswersTheRFC8448Request(t *testing.T) {
	tr, ch1, ch2, hrr, _ := hrrTrace(t)
	priv, _ := curves[handshake.GroupX25519].NewPrivateKey(tr.ClientX25519Private)
	first := &Client{Hello: ch1, suites: ch1.CipherSuites, group: handshake.GroupX25519, priv: priv, raw: tr.ClientHello1}
	second, err := first.Retry(hrr)
	if err != nil {
		t.Fatal(err)
	}
	if second.Hello.Random != ch1.Random || len(second.Hello.KeyShares) != 1 || second.Hello.KeyShares[0].Group != handshake.GroupSecp256r1 ||
		!bytes.Equal(second.Hello.Cookie, hrr.Cookie) {
		t.Errorf("the second hello: %+v", second.Hello)
	}
	// Everything the RFC's second hello carries, ours does: the padding the
	// RFC adds is its own affair.
	for _, e := range ch2.Extensions {
		if e.Type == handshake.ExtKeyShare || e.Type == handshake.ExtPadding {
			continue
		}
		if d, ok := second.Hello.Extension(e.Type); !ok || !bytes.Equal(d, e.Data) {
			t.Errorf("%s differs from the RFC's second hello", handshake.ExtensionName(e.Type))
		}
	}
	if err := checkRetriedHello(ch1, second.Hello, handshake.GroupSecp256r1, hrr.Cookie); err != nil {
		t.Errorf("our own second hello does not pass our own check: %v", err)
	}
}
