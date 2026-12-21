package tls13

import (
	"crypto/hmac"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// clientHandshake is the whole client side of the handshake:
//
//  1. send the ClientHello (the first record carries the legacy version
//     TLS 1.0, as clients do);
//  2. read the ServerHello, check it, and derive the handshake keys;
//  3. read the server's flight under the server's handshake keys, checking
//     each message as it arrives: EncryptedExtensions, an optional
//     CertificateRequest, Certificate (the chain, against the roots and the
//     name), CertificateVerify (the signature, over the transcript so far)
//     and Finished;
//  4. send the client's own flight under the client's handshake keys: a
//     Certificate and CertificateVerify if the server asked, then Finished;
//  5. switch to the application keys.
//
// A fault is answered with a fatal alert under the keys in force.
func (c *Conn) clientHandshake() error {
	cfg := c.ccfg
	if !cfg.InsecureSkipVerify {
		if len(cfg.Roots) == 0 {
			return errors.New("tls13: no trusted roots to check the server against (set Roots, or InsecureSkipVerify)")
		}
		if cfg.ServerName == "" {
			return errors.New("tls13: no ServerName to check the certificate against (set it, or InsecureSkipVerify)")
		}
	}
	cl := cfg.preset
	if cl == nil {
		var err error
		if cl, err = NewClient(*cfg); err != nil {
			return err
		}
	}
	// Once the handshake keys exist an alert goes out under them, as it does
	// from the server.
	var clientHS *record.Protector
	fail := func(err error) error {
		if shouldAlert(err) {
			if clientHS != nil {
				c.wr.Protect(clientHS)
			}
			c.sendAlert(AlertFor(err))
		}
		return err
	}

	hello := record.Message{Type: record.ClientHello, Body: cl.raw[record.MessageHeaderLen:], Raw: cl.raw}
	c.wr.Version = record.VersionTLS10
	err := record.NewMessageWriter(c.wr).Write(hello)
	c.wr.Version = record.VersionTLS12
	if err != nil {
		return err
	}

	// The ServerHello is a plaintext message in a record of its own.
	plain := record.NewMessageReader(c.rd)
	msg, err := plain.Next()
	if err != nil {
		return fail(err)
	}
	if msg.Type != record.ServerHello {
		return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where the ServerHello was due", msg.Type)})
	}
	if err := plain.AtBoundary(); err != nil {
		return fail(err)
	}
	sh, err := handshake.ParseServerHello(msg.Body)
	if err != nil {
		return fail(err)
	}

	// A server that wants a key share for another group says so in a
	// HelloRetryRequest; the client sends its hello again and the real
	// ServerHello follows.
	ccsSent := false
	if sh.IsHelloRetryRequest() {
		if cl, err = cl.Retry(sh); err != nil {
			return fail(err)
		}
		if len(cl.Hello.SessionID) > 0 {
			if _, err := c.wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
				return err
			}
			ccsSent = true
		}
		second := record.Message{Type: record.ClientHello, Body: cl.raw[record.MessageHeaderLen:], Raw: cl.raw}
		if err := record.NewMessageWriter(c.wr).Write(second); err != nil {
			return err
		}
		plain.AllowCompatCCS = true // the server's dummy record follows its request
		if msg, err = plain.Next(); err != nil {
			return fail(err)
		}
		if msg.Type != record.ServerHello {
			return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where the ServerHello was due", msg.Type)})
		}
		if err := plain.AtBoundary(); err != nil {
			return fail(err)
		}
		if sh, err = handshake.ParseServerHello(msg.Body); err != nil {
			return fail(err)
		}
	}
	kx, err := cl.ProcessServerHello(sh)
	if err != nil {
		return fail(err)
	}
	keys := kx.Keys
	tx := keys.Transcript
	var serverHS *record.Protector
	if clientHS, serverHS, err = keys.Protectors(); err != nil {
		return fail(err)
	}

	in := record.NewProtectedReader(c.rd, serverHS)
	in.AllowCompatCCS = true
	msgs := record.NewMessageReader(in)
	next := func() (record.Message, error) {
		m, err := msgs.Next()
		if err != nil {
			return m, fail(err)
		}
		return m, nil
	}
	unexpected := func(m record.Message, due string) error {
		return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s where %s was due", m.Type, due)})
	}

	// EncryptedExtensions.
	m, err := next()
	if err != nil {
		return err
	}
	if m.Type != record.EncryptedExtensions {
		return unexpected(m, "EncryptedExtensions")
	}
	ee, err := handshake.ParseEncryptedExtensions(m.Body)
	if err != nil {
		return fail(err)
	}
	// An extension may answer one the client sent; supported_groups is the one
	// a server may add of its own.
	for _, e := range ee.Extensions {
		if e.Type != handshake.ExtSupportedGroups && !cl.Hello.Has(e.Type) {
			return fail(&record.Error{Alert: record.UnsupportedExtension, Reason: fmt.Sprintf("%s in EncryptedExtensions, which was not offered", handshake.ExtensionName(e.Type))})
		}
		if e.Type == handshake.ExtALPN && !offered(cl.Hello.ALPN, ee.ALPN) {
			return fail(&record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("the server selected %q, which was not offered", ee.ALPN)})
		}
	}
	tx.Add(m.Raw)

	// A resumed handshake goes from EncryptedExtensions to Finished: the
	// certificates are the ones of the session being resumed.
	var request *handshake.CertificateRequest
	var peer, verified []*x509.Certificate
	var scheme uint16
	if kx.Resumed {
		peer, verified = cl.session.PeerCertificates, cl.session.VerifiedChain
	} else {
		// An optional CertificateRequest, then the Certificate.
		if m, err = next(); err != nil {
			return err
		}
		if m.Type == record.CertificateRequest {
			if request, err = handshake.ParseCertificateRequest(m.Body); err != nil {
				return fail(err)
			}
			tx.Add(m.Raw)
			if m, err = next(); err != nil {
				return err
			}
		}
		if m.Type != record.Certificate {
			return unexpected(m, "the server's Certificate")
		}
		cm, err := handshake.ParseCertificate(m.Body)
		if err != nil {
			return fail(err)
		}
		if len(cm.Context) != 0 {
			return fail(&record.Error{Alert: record.IllegalParameter, Reason: "a server's certificate_request_context is not empty"})
		}
		if len(cm.Chain) == 0 {
			return fail(&record.Error{Alert: record.DecodeError, Reason: "the server sent no certificate"})
		}
		peer, verified, err = checkPeerChain(cm, cfg.Roots, cfg.Now, x509.ExtKeyUsageServerAuth, cfg.ServerName, cfg.InsecureSkipVerify)
		if err != nil {
			return fail(err)
		}
		tx.Add(m.Raw)

		// CertificateVerify: the server proves it holds the certificate's key.
		if m, err = next(); err != nil {
			return err
		}
		if m.Type != record.CertificateVerify {
			return unexpected(m, "the server's CertificateVerify")
		}
		if err := checkCertificateVerify(m, peer[0], true, tx.Sum()); err != nil {
			return fail(err)
		}
		cv, _ := handshake.ParseCertificateVerify(m.Body)
		scheme = cv.Scheme
		tx.Add(m.Raw)
	}

	// Finished: the server proves it saw the same handshake.
	if m, err = next(); err != nil {
		return err
	}
	if m.Type != record.Finished {
		return unexpected(m, "the server's Finished")
	}
	serverKey, err := keysched.FinishedKey(keys.Suite, keys.ServerSecret)
	if err != nil {
		return fail(err)
	}
	want := keysched.FinishedVerifyData(keys.Suite, serverKey, tx.Sum())
	if len(m.Body) != len(want) {
		return fail(&record.Error{Alert: record.DecodeError, Reason: fmt.Sprintf("Finished of %d bytes, want %d", len(m.Body), len(want))})
	}
	if !hmac.Equal(m.Body, want) {
		return fail(&record.Error{Alert: record.DecryptError, Reason: "the server's Finished does not match the transcript"})
	}
	if err := msgs.AtBoundary(); err != nil {
		return fail(err)
	}
	tx.Add(m.Raw)

	// The application keys come from the transcript through the server's
	// Finished, whatever the client sends next.
	if err := keys.Schedule.ExtractMaster(); err != nil {
		return fail(err)
	}
	clientApp, serverApp, err := keys.Schedule.ApplicationTraffic(tx.Sum())
	if err != nil {
		return fail(err)
	}
	random := cl.Hello.Random[:]
	if err := cfg.KeyLog.Log(keysched.LabelClientTraffic0, random, clientApp); err != nil {
		return fail(err)
	}
	if err := cfg.KeyLog.Log(keysched.LabelServerTraffic0, random, serverApp); err != nil {
		return fail(err)
	}
	clientAppProt, err := ProtectorFor(keys.Suite, clientApp)
	if err != nil {
		return fail(err)
	}
	serverAppProt, err := ProtectorFor(keys.Suite, serverApp)
	if err != nil {
		return fail(err)
	}

	// The client's flight.
	var flight []record.Message
	if request != nil {
		chain := &handshake.Certificate{Context: request.Context}
		scheme := uint16(0)
		if id := cfg.Identity; id != nil && len(id.Chain) > 0 && id.Key != nil {
			if s, err := ChooseSignatureScheme(id.Key.Public(), request.SignatureAlgorithms); err == nil {
				scheme = s
				for _, der := range id.Chain {
					chain.Chain = append(chain.Chain, handshake.CertificateEntry{DER: der})
				}
			}
		}
		cmsg, err := chain.Message()
		if err != nil {
			return fail(err)
		}
		tx.Add(cmsg.Raw)
		flight = append(flight, cmsg)
		if scheme != 0 {
			sig, err := Sign(nil, cfg.Identity.Key, scheme, SignedContent(false, tx.Sum()))
			if err != nil {
				return fail(err)
			}
			vmsg, err := (&handshake.CertificateVerify{Scheme: scheme, Signature: sig}).Message()
			if err != nil {
				return fail(err)
			}
			tx.Add(vmsg.Raw)
			flight = append(flight, vmsg)
		}
	}
	clientKey, err := keysched.FinishedKey(keys.Suite, keys.ClientSecret)
	if err != nil {
		return fail(err)
	}
	fin := handshake.FinishedMessage(keysched.FinishedVerifyData(keys.Suite, clientKey, tx.Sum()))
	tx.Add(fin.Raw)
	flight = append(flight, fin)

	// A client that asked for compatibility mode sends the dummy
	// change_cipher_spec before its second flight.
	if len(cl.Hello.SessionID) > 0 && !ccsSent {
		if _, err := c.wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
			return err
		}
	}
	c.wr.Protect(clientHS)
	if err := record.NewMessageWriter(c.wr).Write(flight...); err != nil {
		return err
	}
	c.wr.Protect(clientAppProt)
	c.prd = record.NewProtectedReader(c.rd, serverAppProt)
	c.startTraffic(keys.Suite, clientApp, serverApp, cl.Hello.Random[:], cfg.KeyLog, cfg.KeyUpdateAfter)

	state := &ConnectionState{
		Version:           handshake.VersionTLS13,
		CipherSuite:       kx.Suite,
		Group:             kx.Group,
		SignatureScheme:   scheme,
		ServerName:        cfg.ServerName,
		ALPN:              ee.ALPN,
		ClientRandom:      cl.Hello.Random,
		HelloRetryRequest: cl.retried,
		Resumed:           kx.Resumed,
		PeerCertificates:  peer,
		VerifiedChain:     verified,
	}
	c.recordHandshakeStats(state)
	c.state.Store(state)
	res, err := keys.Schedule.ResumptionMaster(tx.Sum())
	if err != nil {
		return fail(err)
	}
	c.resumptionMaster = res
	return nil
}

func offered(list [][]byte, selected string) bool {
	for _, p := range list {
		if string(p) == selected {
			return true
		}
	}
	return false
}
