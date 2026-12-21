package tls13

import (
	"bytes"
	"crypto/ecdh"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// The server answers the resumed ClientHello of RFC 8448 with the ServerHello
// and the flight (EncryptedExtensions and Finished, no certificate) byte for
// byte, once the binder has been checked against the PSK of the earlier
// handshake.
func TestServerReplaysTheResumedHandshakeOfRFC8448(t *testing.T) {
	tr, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	shMsg, err := handshake.ParseServerHello(tr.ServerHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	eeMsg, err := handshake.ParseEncryptedExtensions(tr.EncryptedExtensions[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	suite, _ := keysched.SuiteByID(TLSAES128GCMSHA256)

	now := time.Now()
	var keylog bytes.Buffer
	cfg := &ServerConfig{
		Identity:        testIdentity(t),
		ExtraExtensions: eeMsg.Extensions,
		Rand:            bytes.NewReader(append(append([]byte(nil), shMsg.Random[:]...), tr.ServerX25519Private...)),
		KeyLog:          keysched.NewKeyLog(&keylog),
		SessionTickets:  true,
		TicketKeys:      []TicketKey{mustTicketKey(t)},
		Now:             func() time.Time { return now },
		ticketOpen: func([]byte) (*sessionState, bool) {
			return &sessionState{Suite: TLSAES128GCMSHA256, PSK: tr.PSK, Created: now.Add(-time.Second), ServerName: "server"}, true
		},
	}
	client, srv, done := serve(t, cfg)

	hello := record.Record{Type: record.Handshake, Version: record.VersionTLS10, Fragment: tr.ClientHello}.Marshal()
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, client, len(tr.ServerHelloRecord)); !bytes.Equal(got, tr.ServerHelloRecord) {
		t.Fatalf("ServerHello record\n got %x\nwant %x", got, tr.ServerHelloRecord)
	}
	if got := readN(t, client, len(tr.ServerFlightRecord)); !bytes.Equal(got, tr.ServerFlightRecord) {
		t.Fatalf("server flight record\n got %x\nwant %x", got, tr.ServerFlightRecord)
	}

	// The client's Finished, from the RFC's secrets and the transcript so far.
	tx := keysched.NewTranscript(suite)
	for _, m := range [][]byte{tr.ClientHello, tr.ServerHello, tr.EncryptedExtensions, tr.ServerFinished} {
		tx.Add(m)
	}
	key, err := keysched.FinishedKey(suite, tr.ClientHandshakeTraffic.Expanded)
	if err != nil {
		t.Fatal(err)
	}
	fin := handshake.FinishedMessage(keysched.FinishedVerifyData(suite, key, tx.Sum()))
	prot, err := ProtectorFor(suite, tr.ClientHandshakeTraffic.Expanded)
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, client)
	w := record.NewWriter(client)
	w.Protect(prot)
	if _, err := w.Write(record.Handshake, fin.Raw); err != nil {
		t.Fatal(err)
	}
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}

	st := srv.ConnectionState()
	if !st.Resumed || st.CipherSuite != TLSAES128GCMSHA256 || st.Group != handshake.GroupX25519 || st.SignatureScheme != 0 || len(st.PeerCertificates) != 0 {
		t.Errorf("state %+v", st)
	}
	random := shMsgClientRandom2(t, tr)
	for label, secret := range map[string][]byte{
		keysched.LabelClientHandshake: tr.ClientHandshakeTraffic.Expanded,
		keysched.LabelServerHandshake: tr.ServerHandshakeTraffic.Expanded,
		keysched.LabelClientTraffic0:  tr.ClientApplicationTraffic.Expanded,
		keysched.LabelServerTraffic0:  tr.ServerApplicationTraffic.Expanded,
	} {
		if line := fmt.Sprintf("%s %x %x\n", label, random, secret); !bytes.Contains(keylog.Bytes(), []byte(line)) {
			t.Errorf("the key log lacks %q", line)
		}
	}
}

func shMsgClientRandom2(t *testing.T, tr *rfc8448.ResumedTrace) []byte {
	t.Helper()
	ch, err := handshake.ParseClientHello(tr.ClientHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	return ch.Random[:]
}

// The client's side of the same trace: given the PSK, the identity and the age
// the RFC's hello carries, the client writes that ClientHello byte for byte
// (the binder included), and with the RFC's ServerHello it reaches the same
// handshake secrets and knows the handshake is a resumption.
func TestClientOffersAndResumesAsInRFC8448(t *testing.T) {
	tr, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := handshake.ParseClientHello(tr.ClientHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.PSKIdentities) != 1 {
		t.Fatalf("%d identities", len(ch.PSKIdentities))
	}
	id := ch.PSKIdentities[0]
	session := &Session{Suite: TLSAES128GCMSHA256, PSK: tr.PSK, Ticket: id.Identity}

	// The hello without its pre_shared_key extension, which the client adds last.
	bare := *ch
	bare.Extensions = without(ch.Extensions, handshake.ExtPreSharedKey)
	body, err := withBinder(&bare, session, id.ObfuscatedAge, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := tr.ClientHello[record.MessageHeaderLen:]; !bytes.Equal(body, want) {
		t.Fatalf("ClientHello\n got %x\nwant %x", body, want)
	}

	priv, err := ecdh.X25519().NewPrivateKey(tr.ClientX25519Private)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	c := presetClient(ch, handshake.GroupX25519, priv, tr.ClientHello, keysched.NewKeyLog(&log))
	c.session = session
	sh, err := handshake.ParseServerHello(tr.ServerHello[record.MessageHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	kx, err := c.ProcessServerHello(sh)
	if err != nil {
		t.Fatal(err)
	}
	if !kx.Resumed || !bytes.Equal(kx.Keys.ClientSecret, tr.ClientHandshakeTraffic.Expanded) || !bytes.Equal(kx.Keys.ServerSecret, tr.ServerHandshakeTraffic.Expanded) {
		t.Errorf("resumed %v, client secret %x, server secret %x", kx.Resumed, kx.Keys.ClientSecret, kx.Keys.ServerSecret)
	}

	// A ServerHello that selects the ticket when none was offered is refused.
	c2 := presetClient(ch, handshake.GroupX25519, priv, tr.ClientHello, nil)
	if _, err := c2.ProcessServerHello(sh); err == nil {
		t.Error("a pre_shared_key that was not offered was accepted")
	}
}
