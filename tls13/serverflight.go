package tls13

import (
	"crypto/hmac"
	"errors"
	"fmt"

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

	finishedKey, err := keysched.FinishedKey(keys.Suite, keys.ServerSecret)
	if err != nil {
		return fail(err)
	}
	fin := handshake.FinishedMessage(keysched.FinishedVerifyData(keys.Suite, finishedKey, tx.Sum()))
	tx.Add(fin.Raw)

	if err := record.NewMessageWriter(c.wr).Write(ee, cert, cv, fin); err != nil {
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
	want := keysched.FinishedVerifyData(keys.Suite, clientFinishedKey, tx.Sum())
	c.wr.Protect(serverAppProt)

	// The client's Finished arrives under the client's handshake keys; the
	// dummy change_cipher_spec a client in compatibility mode sends before it
	// is skipped.
	in := record.NewProtectedReader(c.rd, clientHS)
	in.AllowCompatCCS = true
	msgs := record.NewMessageReader(in)
	msg, err := msgs.Next()
	if err != nil {
		return fail(err)
	}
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
	c.state.Store(&ConnectionState{
		Version:         handshake.VersionTLS13,
		CipherSuite:     neg.Suite,
		Group:           neg.Group,
		SignatureScheme: neg.Signature,
		ServerName:      hs.ClientHello.ServerName,
		ALPN:            neg.ALPN,
		ClientRandom:    hs.ClientHello.Random,
	})
	return nil
}
