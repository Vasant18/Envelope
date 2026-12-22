package tls13

import (
	"bytes"
	"crypto/hmac"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// ServerHandshake is a server's state after the first flight.
type ServerHandshake struct {
	// ClientHello is the one the handshake went on from: the second, if the
	// server asked for it to be sent again.
	ClientHello *handshake.ClientHello
	Negotiated  *Negotiated
	Keys        *HandshakeKeys

	// Retried is set if the server sent a HelloRetryRequest.
	Retried bool

	// Resumption is set if the client's ticket was accepted; the handshake
	// then has no Certificate and no CertificateVerify.
	Resumption *Resumption
}

// ServeKeyExchange is the first server flight: it reads the ClientHello from
// rw, negotiates, writes the ServerHello (followed by the compatibility
// change_cipher_spec, if the client asked for compatibility mode by sending
// a session id), and runs the key schedule to the handshake traffic secrets,
// which it logs if the config has a key log. A client that sent no key share
// for a group the server accepts is sent a HelloRetryRequest first, and its
// second ClientHello is read.
//
// A fault in what the client sent is answered with a fatal alert before the
// error is returned; a client that does not speak TLS at all gets none. On
// an error after the ClientHello was read, the result still holds it.
func ServeKeyExchange(rw io.ReadWriter, cfg *ServerConfig) (*ServerHandshake, error) {
	return serveKeyExchange(record.NewReader(rw), record.NewWriter(rw), cfg)
}

// serveKeyExchange is ServeKeyExchange over a reader and writer the caller
// goes on using for the rest of the handshake.
func serveKeyExchange(rd *record.Reader, wr *record.Writer, cfg *ServerConfig) (*ServerHandshake, error) {
	alert := func(err error) {
		wr.Write(record.Alert, record.MarshalAlert(record.LevelFatal, AlertFor(err)))
	}
	fail := func(err error) (*ServerHandshake, error) {
		if shouldAlert(err) {
			alert(err)
		}
		return nil, err
	}

	rd.Limit = record.MaxPlaintext
	msgs := record.NewMessageReader(rd)
	msg, err := msgs.Next()
	if err != nil {
		return fail(err)
	}
	rd.Limit = record.MaxCiphertext
	if msg.Type != record.ClientHello {
		return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: "the first handshake message is " + msg.Type.String() + ", not a ClientHello"})
	}
	ch, err := handshake.ParseClientHello(msg.Body)
	if err != nil {
		return fail(err)
	}
	neg, err := Negotiate(ch, cfg)

	// A group both sides support but no share for it: ask for the hello again.
	var tx *keysched.Transcript
	var secondErr error // the verdict on the second ClientHello, set inside the block below
	retried := false
	var retry *RetryRequiredError
	if errors.As(err, &retry) {
		suite, ok := keysched.SuiteByID(retry.Suite)
		if !ok {
			return &ServerHandshake{ClientHello: ch}, fmt.Errorf("tls13: cipher suite %#04x has no key schedule", retry.Suite)
		}
		hrr := &handshake.ServerHello{
			LegacyVersion: handshake.VersionTLS12,
			Random:        handshake.HelloRetryRequestRandom,
			SessionID:     append([]byte(nil), ch.SessionID...),
			CipherSuite:   retry.Suite,
			Extensions: []handshake.Extension{
				handshake.SelectedVersionExtension(handshake.VersionTLS13),
				handshake.RetryKeyShareExtension(retry.Group),
			},
		}
		hrrMsg, err := hrr.Message()
		if err != nil {
			return &ServerHandshake{ClientHello: ch}, err
		}
		// The transcript from here: the first ClientHello is replaced by its
		// hash, then the HelloRetryRequest, then the second ClientHello.
		tx = keysched.NewTranscript(suite)
		tx.Add(msg.Raw)
		tx.ReplaceWithMessageHash()
		tx.Add(hrrMsg.Raw)
		if err := record.NewMessageWriter(wr).Write(hrrMsg); err != nil {
			return &ServerHandshake{ClientHello: ch}, err
		}
		if len(ch.SessionID) > 0 {
			if _, err := wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
				return &ServerHandshake{ClientHello: ch}, err
			}
		}

		rd.Limit = record.MaxPlaintext
		msgs.AllowCompatCCS = true
		msg2, err := msgs.Next()
		rd.Limit = record.MaxCiphertext
		if err != nil {
			return fail(err)
		}
		if msg2.Type != record.ClientHello {
			return fail(&record.Error{Alert: record.UnexpectedMessage, Reason: "the answer to a HelloRetryRequest is " + msg2.Type.String() + ", not a ClientHello"})
		}
		ch2, err := handshake.ParseClientHello(msg2.Body)
		if err != nil {
			return fail(err)
		}
		if err := checkRetriedHello(ch, ch2, retry.Group, nil); err != nil {
			alert(err)
			return &ServerHandshake{ClientHello: ch2}, err
		}
		retried = true
		ch, msg = ch2, msg2
		neg, secondErr = Negotiate(ch, cfg)
		if errors.As(secondErr, &retry) {
			secondErr = &record.Error{Alert: record.IllegalParameter, Reason: "the second ClientHello still has no key share for " + handshake.GroupName(retry.Group)}
		}
	}
	if retried {
		err = secondErr
	}
	if err != nil {
		alert(err)
		return &ServerHandshake{ClientHello: ch}, err
	}

	// A ticket the client offers and this server can open resumes the session:
	// the PSK joins the key schedule and the ServerHello says which identity.
	var psk []byte
	if cfg.SessionTickets {
		res, err := tryResume(cfg, ch, msg.Raw, tx, neg)
		if err != nil {
			alert(err)
			return &ServerHandshake{ClientHello: ch}, err
		}
		if res != nil {
			neg.Resumption, psk = res, res.state.PSK
			neg.Suite, neg.Hello.CipherSuite = res.state.Suite, res.state.Suite
			neg.Hello.Extensions = append([]handshake.Extension{handshake.SelectedIdentityExtension(uint16(res.Index))}, neg.Hello.Extensions...)
		}
	}
	out, err := neg.Hello.Message()
	if err != nil {
		return &ServerHandshake{ClientHello: ch}, err
	}
	suite, ok := keysched.SuiteByID(neg.Suite)
	if !ok {
		return &ServerHandshake{ClientHello: ch}, fmt.Errorf("tls13: cipher suite %#04x has no key schedule", neg.Suite)
	}
	if !retried {
		tx = keysched.NewTranscript(suite)
	}
	tx.Add(msg.Raw)
	keys, err := deriveHandshakeKeysFrom(suite, psk, neg.SharedSecret, tx, out.Raw)
	if err != nil {
		return &ServerHandshake{ClientHello: ch}, err
	}
	hs := &ServerHandshake{ClientHello: ch, Negotiated: neg, Keys: keys, Retried: retried, Resumption: neg.Resumption}
	if err := logHandshakeKeys(cfg.KeyLog, ch.Random[:], keys); err != nil {
		return hs, err
	}
	if err := record.NewMessageWriter(wr).Write(out); err != nil {
		return hs, err
	}
	// A client that sent a session id is in compatibility mode, and a
	// middlebox that expects the TLS 1.2 shape wants the dummy record; one
	// that sent none is not and does not. After a HelloRetryRequest the one
	// record has been sent already.
	if len(ch.SessionID) > 0 && !retried {
		if _, err := wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
			return hs, err
		}
	}
	return hs, nil
}

// checkRetriedHello checks the second ClientHello against the first (RFC 8446,
// section 4.1.2): it must be the same hello but for the key share, which must
// now be one share for the group asked for.
func checkRetriedHello(first, second *handshake.ClientHello, group uint16, cookie []byte) error {
	bad := func(format string, args ...any) error {
		return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf(format, args...)}
	}
	if first.Random != second.Random {
		return bad("the second ClientHello has a different random")
	}
	if first.LegacyVersion != second.LegacyVersion || !bytes.Equal(first.SessionID, second.SessionID) ||
		!bytes.Equal(first.CompressionMethods, second.CompressionMethods) || !equalU16s(first.CipherSuites, second.CipherSuites) {
		return bad("the second ClientHello changes more than its key share")
	}
	if len(second.KeyShares) != 1 || second.KeyShares[0].Group != group {
		return bad("the second ClientHello does not carry exactly one key share, for %s", handshake.GroupName(group))
	}
	// The extensions the client may change or drop between the two.
	free := map[uint16]bool{handshake.ExtKeyShare: true, handshake.ExtPadding: true, handshake.ExtEarlyData: true, handshake.ExtPreSharedKey: true, handshake.ExtCookie: true}
	switch {
	case len(cookie) == 0 && second.Has(handshake.ExtCookie):
		return bad("a cookie in the second ClientHello that the server did not send")
	case len(cookie) > 0 && !bytes.Equal(second.Cookie, cookie):
		return bad("the second ClientHello does not echo the server's cookie")
	}
	for _, e := range first.Extensions {
		if free[e.Type] {
			continue
		}
		d, ok := second.Extension(e.Type)
		if !ok {
			return bad("the second ClientHello leaves out %s", handshake.ExtensionName(e.Type))
		}
		if !bytes.Equal(d, e.Data) {
			return bad("the second ClientHello changes %s", handshake.ExtensionName(e.Type))
		}
	}
	for _, e := range second.Extensions {
		if free[e.Type] {
			continue
		}
		if !first.Has(e.Type) {
			return bad("the second ClientHello adds %s", handshake.ExtensionName(e.Type))
		}
	}
	return nil
}

func equalU16s(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// shouldAlert reports whether an error is one to answer with an alert: a
// protocol fault by the peer, or ours. A client that does not speak TLS, an
// alert from the client, and a broken connection get none.
func shouldAlert(err error) bool {
	var re *record.Error
	var ce *CertificateError
	var retry *RetryRequiredError
	return errors.As(err, &re) || errors.As(err, &ce) || errors.As(err, &retry)
}

// tryResume looks through the identities a client offered for a ticket this
// server can open and trusts. It returns nil when the handshake is to be full:
// no ticket, one that cannot be opened or has expired, one for another name or
// protocol, or one that needs something this server cannot give. A ticket that
// opens but whose binder is wrong is not a reason to fall back: the client
// does not hold the PSK, and the handshake ends with decrypt_error.
//
// prefix is the transcript so far when a HelloRetryRequest came first, or nil;
// the binder covers it and the second ClientHello up to its binders.
func tryResume(cfg *ServerConfig, ch *handshake.ClientHello, raw []byte, prefix *keysched.Transcript, neg *Negotiated) (*Resumption, error) {
	if len(ch.PSKIdentities) == 0 {
		return nil, nil
	}
	if !ch.Has(handshake.ExtPSKKeyExchangeModes) {
		return nil, &record.Error{Alert: record.MissingExtension, Reason: "pre_shared_key without psk_key_exchange_modes"}
	}
	if !contains(ch.PSKModes, pskDHEKE) {
		return nil, nil
	}
	now := cfg.now()
	for i, id := range ch.PSKIdentities {
		var verified []*x509.Certificate
		state, ok := cfg.openTicket(id.Identity)
		if !ok {
			continue
		}
		age := now.Sub(state.Created)
		suite, known := keysched.SuiteByID(state.Suite)
		switch {
		case age < 0 || age >= cfg.ticketLifetime():
		case !known || !contains(ch.CipherSuites, state.Suite) || !contains(cfg.CipherSuites, state.Suite):
		case state.ServerName != ch.ServerName || state.ALPN != neg.ALPN:
		case cfg.ClientAuth == RequireClientCert && len(state.PeerCerts) == 0:
		case cfg.ClientAuth != NoClientCert && len(state.PeerCerts) > 0 && !cfg.trustsClient(state, &verified):
		case prefix != nil && prefix.Size() != suite.HashLen():
		default:
			bk, err := keysched.BinderKey(suite, state.PSK)
			if err != nil {
				return nil, err
			}
			var tx *keysched.Transcript
			if prefix != nil {
				tx = prefix.Clone()
			} else {
				tx = keysched.NewTranscript(suite)
			}
			tx.Add(handshake.TruncateAtBinders(raw, ch.PSKBinders))
			want, err := keysched.Binder(suite, bk, tx.Sum())
			if err != nil {
				return nil, err
			}
			if !hmac.Equal(want, ch.PSKBinders[i]) {
				return nil, &record.Error{Alert: record.DecryptError, Reason: "the PSK binder does not match"}
			}
			if cfg.ClientAuth == NoClientCert {
				state.PeerCerts = nil // not asked for now, so not vouched for
			}
			return &Resumption{Index: i, state: state, verified: verified}, nil
		}
	}
	return nil, nil
}

// pskDHEKE is the PSK key exchange mode that mixes a fresh (EC)DHE secret into
// a resumed handshake; it is the only one this code does.
const pskDHEKE = 1

// trustsClient checks the certificates a session remembers against the CAs
// the server trusts now, at the time now: a CA taken out of ClientRoots, or a
// certificate that has since expired, no longer carries a session.
func (c *ServerConfig) trustsClient(state *sessionState, verified *[]*x509.Certificate) bool {
	chain, err := certs.VerifyChain(state.PeerCerts, certs.VerifyOptions{Roots: c.ClientRoots, Now: c.now(), Usage: x509.ExtKeyUsageClientAuth})
	*verified = chain
	return err == nil
}
