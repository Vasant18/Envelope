package tls13

import (
	"errors"
	"io"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// ServerHandshake is a server's state after the first flight.
type ServerHandshake struct {
	ClientHello *handshake.ClientHello
	Negotiated  *Negotiated
	Keys        *HandshakeKeys
}

// ServeKeyExchange is the first server flight: it reads the ClientHello from
// rw, negotiates, writes the ServerHello (followed by the compatibility
// change_cipher_spec, if the client asked for compatibility mode by sending
// a session id), and runs the key schedule to
// the handshake traffic secrets, which it logs if the config has a key log.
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
	fail := func(err error) (*ServerHandshake, error) {
		if shouldAlert(err) {
			wr.Write(record.Alert, record.MarshalAlert(record.LevelFatal, AlertFor(err)))
		}
		return nil, err
	}

	rd.Limit = record.MaxPlaintext
	msg, err := record.NewMessageReader(rd).Next()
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
	if err != nil {
		wr.Write(record.Alert, record.MarshalAlert(record.LevelFatal, AlertFor(err)))
		return &ServerHandshake{ClientHello: ch}, err
	}
	out, err := neg.Hello.Message()
	if err != nil {
		return &ServerHandshake{ClientHello: ch}, err
	}
	keys, err := deriveHandshakeKeys(neg.Suite, neg.SharedSecret, msg.Raw, out.Raw)
	if err != nil {
		return &ServerHandshake{ClientHello: ch}, err
	}
	hs := &ServerHandshake{ClientHello: ch, Negotiated: neg, Keys: keys}
	if err := logHandshakeKeys(cfg.KeyLog, ch.Random[:], keys); err != nil {
		return hs, err
	}
	if err := record.NewMessageWriter(wr).Write(out); err != nil {
		return hs, err
	}
	// A client that sent a session id is in compatibility mode, and a
	// middlebox that expects the TLS 1.2 shape wants the dummy record; one
	// that sent none is not and does not.
	if len(ch.SessionID) > 0 {
		if _, err := wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
			return hs, err
		}
	}
	return hs, nil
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
