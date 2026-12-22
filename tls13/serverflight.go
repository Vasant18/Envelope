package tls13

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// serverHandshake is the whole server side of the handshake. After the
// ServerHello (ServeKeyExchange), the server:
//
//  1. sends EncryptedExtensions, Certificate, CertificateVerify and Finished
//     in one flight, under the server's handshake keys;
//  2. switches what it writes to the server application keys;
//  3. reads the client's Finished under the client's handshake keys, checks
//     it, and switches what it reads to the client application keys.
//
// A fault after the ServerHello is answered with a fatal alert under the
// keys in force when it happened.
func (c *Conn) serverHandshake() error {
	cfg := c.cfg
	id := cfg.Identity
	if id == nil || len(id.Chain) == 0 || id.Key == nil {
		return errors.New("tls13: the server config has no certificate and key")
	}
	if cfg.ClientAuth != NoClientCert && len(cfg.ClientRoots) == 0 {
		return errors.New("tls13: the server asks for client certificates but has no ClientRoots to check them against")
	}
	if cfg.SessionTickets && len(cfg.TicketKeys) == 0 {
		return errors.New("tls13: SessionTickets needs at least one of TicketKeys")
	}
	hs, err := serveKeyExchange(c.rd, c.wr, cfg)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		if shouldAlert(err) {
			c.sendAlert(AlertFor(err))
		}
		return err
	}

	keys, neg := hs.Keys, hs.Negotiated
	resumed := hs.Resumption != nil
	clientHS, serverHS, err := keys.Protectors()
	if err != nil {
		return fail(err)
	}
	c.wr.Protect(serverHS)
	c.wr.PadBlock = cfg.PadBlock

	// The flight. Each message joins the transcript as it is made, because
	// CertificateVerify signs the transcript so far and Finished MACs it.
	tx := keys.Transcript
	var extensions []handshake.Extension
	if neg.ALPN != "" {
		extensions = append(extensions, handshake.SelectedALPNExtension(neg.ALPN))
	}
	extensions = append(extensions, cfg.ExtraExtensions...)
	ee, err := (&handshake.EncryptedExtensions{Extensions: extensions}).Message()
	if err != nil {
		return fail(err)
	}
	tx.Add(ee.Raw)
	flight := []record.Message{ee}

	// Mutual TLS: ask for the client's certificate right after
	// EncryptedExtensions, with the signature schemes this side can check.
	askForCertificate := cfg.ClientAuth != NoClientCert && !resumed
	if askForCertificate {
		req, err := (&handshake.CertificateRequest{Extensions: []handshake.Extension{handshake.SignatureAlgorithmsExtension(signatureAlgorithms...)}}).Message()
		if err != nil {
			return fail(err)
		}
		tx.Add(req.Raw)
		flight = append(flight, req)
	}

	// A resumed handshake proves who the server is with the PSK and the
	// Finished, and has no certificate of its own to send.
	if !resumed {
		entries := make([]handshake.CertificateEntry, len(id.Chain))
		for i, der := range id.Chain {
			entries[i] = handshake.CertificateEntry{DER: der}
		}
		cert, err := (&handshake.Certificate{Chain: entries}).Message()
		if err != nil {
			return fail(err)
		}
		tx.Add(cert.Raw)

		sig, err := Sign(nil, id.Key, neg.Signature, SignedContent(true, tx.Sum()))
		if err != nil {
			return fail(err)
		}
		cv, err := (&handshake.CertificateVerify{Scheme: neg.Signature, Signature: sig}).Message()
		if err != nil {
			return fail(err)
		}
		tx.Add(cv.Raw)
		flight = append(flight, cert, cv)
	}

	finishedKey, err := keysched.FinishedKey(keys.Suite, keys.ServerSecret)
	if err != nil {
		return fail(err)
	}
	fin := handshake.FinishedMessage(keysched.FinishedVerifyData(keys.Suite, finishedKey, tx.Sum()))
	tx.Add(fin.Raw)

	flight = append(flight, fin)
	if err := record.NewMessageWriter(c.wr).Write(flight...); err != nil {
		return err
	}

	// The application keys come from the transcript through the server's
	// Finished. The server writes under its own from here on.
	if err := keys.Schedule.ExtractMaster(); err != nil {
		return fail(err)
	}
	clientApp, serverApp, err := keys.Schedule.ApplicationTraffic(tx.Sum())
	if err != nil {
		return fail(err)
	}
	random := hs.ClientHello.Random[:]
	if err := cfg.KeyLog.Log(keysched.LabelClientTraffic0, random, clientApp); err != nil {
		return fail(err)
	}
	if err := cfg.KeyLog.Log(keysched.LabelServerTraffic0, random, serverApp); err != nil {
		return fail(err)
	}
	serverAppProt, err := ProtectorFor(keys.Suite, serverApp)
	if err != nil {
		return fail(err)
	}
	clientAppProt, err := ProtectorFor(keys.Suite, clientApp)
	if err != nil {
		return fail(err)
	}
	clientFinishedKey, err := keysched.FinishedKey(keys.Suite, keys.ClientSecret)
	if err != nil {
		return fail(err)
	}
	c.wr.Protect(serverAppProt)

	// The client's last flight arrives under the client's handshake keys; the
	// dummy change_cipher_spec a client in compatibility mode sends before it
	// is skipped.
	in := record.NewProtectedReader(c.rd, clientHS)
	in.AllowCompatCCS = true
	msgs := record.NewMessageReader(in)
	next := func() (record.Message, error) {
		m, err := msgs.Next()
		if err != nil {
			return m, fail(err)
		}
		return m, nil
	}
	msg, err := next()
	if err != nil {
		return err
	}

	var peer, verified []*x509.Certificate
	if askForCertificate {
		if msg.Type != record.Certificate {
			return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where the client's Certificate was due", msg.Type)})
		}
		cm, err := handshake.ParseCertificate(msg.Body)
		if err != nil {
			return fail(err)
		}
		if len(cm.Context) != 0 {
			return fail(&record.Error{Alert: record.IllegalParameter, Reason: "the certificate_request_context is not the empty one that was sent"})
		}
		tx.Add(msg.Raw)
		if len(cm.Chain) == 0 {
			if cfg.ClientAuth == RequireClientCert {
				return fail(&record.Error{Alert: record.CertificateRequired, Reason: "the client sent no certificate"})
			}
		} else {
			if peer, verified, err = checkPeerChain(cm, cfg.ClientRoots, cfg.Now, x509.ExtKeyUsageClientAuth, "", false); err != nil {
				return fail(err)
			}
			if msg, err = next(); err != nil {
				return err
			}
			if msg.Type != record.CertificateVerify {
				return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where the client's CertificateVerify was due", msg.Type)})
			}
			if err := checkCertificateVerify(msg, peer[0], false, tx.Sum()); err != nil {
				return fail(err)
			}
			tx.Add(msg.Raw)
		}
		if msg, err = next(); err != nil {
			return err
		}
	}

	want := keysched.FinishedVerifyData(keys.Suite, clientFinishedKey, tx.Sum())
	if msg.Type != record.Finished {
		return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where the client's Finished was due", msg.Type)})
	}
	if len(msg.Body) != len(want) {
		return fail(&record.Error{Alert: record.DecodeError, Reason: fmt.Sprintf("Finished of %d bytes, want %d", len(msg.Body), len(want))})
	}
	if !hmac.Equal(msg.Body, want) {
		return fail(&record.Error{Alert: record.DecryptError, Reason: "the client's Finished does not match the transcript"})
	}
	if err := msgs.AtBoundary(); err != nil {
		return fail(err)
	}
	tx.Add(msg.Raw)

	c.prd = record.NewProtectedReader(c.rd, clientAppProt)
	c.startTraffic(keys.Suite, serverApp, clientApp, hs.ClientHello.Random[:], cfg.KeyLog, cfg.KeyUpdateAfter)
	state := &ConnectionState{
		Version:           handshake.VersionTLS13,
		CipherSuite:       neg.Suite,
		Group:             neg.Group,
		SignatureScheme:   neg.Signature,
		ServerName:        hs.ClientHello.ServerName,
		ALPN:              neg.ALPN,
		ClientRandom:      hs.ClientHello.Random,
		HelloRetryRequest: hs.Retried,
		Resumed:           resumed,
		PeerCertificates:  peer,
		VerifiedChain:     verified,
	}
	var peerDER [][]byte
	if resumed {
		state.SignatureScheme = 0
		for _, der := range hs.Resumption.state.PeerCerts {
			if cert, err := x509.ParseCertificate(der); err == nil {
				state.PeerCertificates = append(state.PeerCertificates, cert)
			}
		}
		state.VerifiedChain = hs.Resumption.verified
		peerDER = hs.Resumption.state.PeerCerts
	}
	for _, cert := range peer {
		peerDER = append(peerDER, cert.Raw)
	}
	c.recordHandshakeStats(state)
	c.state.Store(state)

	// Tickets for a later handshake, if the config has them on and the client
	// said it could use one.
	if cfg.SessionTickets && contains(hs.ClientHello.PSKModes, pskDHEKE) {
		res, err := keys.Schedule.ResumptionMaster(tx.Sum())
		if err != nil {
			return fail(err)
		}
		if err := c.sendTickets(cfg, keys.Suite, res, hs.ClientHello.ServerName, neg.ALPN, peerDER); err != nil {
			return err
		}
	}
	return nil
}

// sendTickets gives the client a session ticket under the application keys.
func (c *Conn) sendTickets(cfg *ServerConfig, suite keysched.Suite, resumptionMaster []byte, serverName, alpn string, peerDER [][]byte) error {
	// The identity of an authenticated client is kept in the ticket; a chain
	// too big for that is not resumed.
	total := 0
	for _, der := range peerDER {
		total += len(der)
	}
	if len(peerDER) > 255 || total > 16<<10 {
		return nil
	}
	nonce := []byte{0}
	psk, err := keysched.ResumptionPSK(suite, resumptionMaster, nonce)
	if err != nil {
		return err
	}
	var ageAdd [4]byte
	if _, err := io.ReadFull(rand.Reader, ageAdd[:]); err != nil {
		return err
	}
	add := uint32(ageAdd[0])<<24 | uint32(ageAdd[1])<<16 | uint32(ageAdd[2])<<8 | uint32(ageAdd[3])
	life := cfg.ticketLifetime()
	ticket, err := sealTicket(cfg.TicketKeys, &sessionState{
		Suite: suite.ID, PSK: psk, Created: cfg.now(), AgeAdd: add, ServerName: serverName, ALPN: alpn, PeerCerts: peerDER,
	})
	if err != nil {
		return err
	}
	msg, err := (&handshake.NewSessionTicket{Lifetime: uint32(life / time.Second), AgeAdd: add, Nonce: nonce, Ticket: ticket}).Message()
	if err != nil {
		return err
	}
	_, err = c.wr.Write(record.Handshake, msg.Raw)
	return err
}
