package attack

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
	"github.com/Vasant18/Envelope/tls13"
)

// stolenKey: the attacker has recorded a whole conversation, and later steals
// the server's private key.
func stolenKey(e *Env) (*Result, error) {
	r := &Result{Verdict: Partly}

	var secrets bytes.Buffer
	scfg := e.ServerConfig()
	scfg.KeyLog = keysched.NewKeyLog(&secrets)
	s := e.session(nil, nil, scfg)
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	secret := []byte("card number 4111 1111 1111 1111")
	go s.client.Write(secret)
	if _, err := readN(s.server, len(secret)); err != nil {
		return nil, err
	}
	s.server.Close()
	s.close()
	toServer, toClient := s.relay.Seen(ToServer), s.relay.Seen(ToClient)
	r.step("attacker", "recorded the whole connection: %d records from the client, %d from the server", len(toServer), len(toClient))

	// Later: the key is stolen. What can it open?
	key, ok := e.Identity.Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the lab's key is not an ECDSA key")
	}
	r.step("attacker", "steals the server's private key, the one its certificate vouches for")
	chMsgs, _ := record.SplitMessages(toServer[0].Fragment)
	shMsgs, _ := record.SplitMessages(toClient[0].Fragment)
	if len(chMsgs) != 1 || len(shMsgs) != 1 {
		return nil, fmt.Errorf("the recording does not start with the two hellos")
	}
	sh, err := handshake.ParseServerHello(shMsgs[0].Body)
	if err != nil {
		return nil, err
	}
	var flight *record.Record
	for i := range toClient {
		if toClient[i].Type == record.ApplicationData {
			flight = &toClient[i]
			break
		}
	}
	if flight == nil {
		return nil, fmt.Errorf("no protected record in the recording")
	}

	// The key is not a shared secret: try it as one anyway.
	guess := make([]byte, 32)
	key.D.FillBytes(guess)
	wrong, err := tls13.HandshakeKeysFor(sh.CipherSuite, guess, chMsgs[0].Raw, shMsgs[0].Raw)
	if err != nil {
		return nil, err
	}
	prot, err := tls13.ProtectorFor(wrong.Suite, wrong.ServerSecret)
	if err != nil {
		return nil, err
	}
	_, _, err = prot.Open(*flight)
	r.step("attacker", "uses the stolen key where the handshake secret should be, to open the server's first encrypted record: %s", say(err))
	if err == nil {
		r.Verdict = NotStopped
	}

	// What would open it: the secret from the key exchange, which both ends
	// computed and neither kept.
	var real []byte
	for _, line := range strings.Split(secrets.String(), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == keysched.LabelServerHandshake {
			real, _ = hex.DecodeString(f[2])
		}
	}
	good, err := tls13.ProtectorFor(wrong.Suite, real)
	if err != nil {
		return nil, err
	}
	typ, _, err := good.Open(*flight)
	if err != nil {
		return nil, fmt.Errorf("the real secret does not open the record: %w", err)
	}
	r.step("attacker", "for contrast, the server_handshake_traffic_secret from the key exchange opens it at once, a %s record: a secret that existed only in the two ends' memory, derived from private values that were thrown away", typ)
	r.step("outcome", "the recording stays unreadable: each connection's keys came from a fresh key exchange, not from the certificate's key (forward secrecy)")

	// But the key is still the server's identity.
	stolen := &certs.Identity{Chain: e.Identity.Chain, Key: e.Identity.Key}
	imp := e.session(nil, nil, &tls13.ServerConfig{Identity: stolen})
	defer imp.close()
	if !imp.ok() {
		r.step("attacker", "tries to pass as the server with the stolen key: %s / %s", say(imp.cerr), say(imp.serr))
		return r, nil
	}
	go imp.client.Write([]byte("password hunter2"))
	got, err := readN(imp.server, 16)
	r.step("attacker", "runs a server with the stolen key and certificate; a client that connects trusts it, and sends %q", got)
	r.step("outcome", "NOT stopped: a certificate vouches for a key, so whoever holds the key is the server until the certificate expires or is revoked")
	if err != nil {
		return nil, err
	}
	return r, nil
}

// rogueRoot: the attacker's own authority is among the roots the client trusts.
func rogueRoot(e *Env) (*Result, error) {
	r := &Result{Verdict: NotStopped}
	rogue, err := certs.NewCA("Rogue CA", time.Now())
	if err != nil {
		return nil, err
	}
	forged, err := rogue.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		return nil, err
	}

	// Control: with the client's roots as they should be, the forgery fails.
	control := e.session(nil, nil, &tls13.ServerConfig{Identity: forged})
	r.step("attacker", "answers as localhost with a certificate from its own authority; the client's roots are as they should be")
	r.step("client", "%s", say(control.cerr))
	control.close()
	if control.cerr == nil {
		return nil, fmt.Errorf("the control case was accepted")
	}

	// The roots have been tampered with.
	ccfg := e.ClientConfig()
	ccfg.Roots = append(ccfg.Roots, rogue.Cert)
	s := e.session(nil, ccfg, &tls13.ServerConfig{Identity: forged})
	defer s.close()
	r.step("attacker", "gets its authority added to the client's trusted roots (an installed profile, malware, a careless click) and tries again")
	if !s.ok() {
		r.step("client", "%s", say(s.cerr))
		r.Verdict = Stopped
		return r, nil
	}
	go s.client.Write([]byte("password hunter2"))
	got, err := readN(s.server, 16)
	if err != nil {
		return nil, err
	}
	chain := s.client.ConnectionState().VerifiedChain
	r.step("client", "completes the handshake and reports the chain verified, ending at %q, one of its trusted roots", chain[len(chain)-1].Subject.CommonName)
	r.step("attacker", "reads %q", got)
	r.step("outcome", "NOT stopped: the whole chain of trust ends at the client's list of roots, and TLS has no way to question that list")
	return r, nil
}
