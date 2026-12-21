package tls13

import (
	"errors"
	"io"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// ServeKeyExchange is the first server flight: it reads the ClientHello from
// rw, negotiates, and writes the ServerHello followed by the compatibility
// change_cipher_spec that TLS 1.3 servers send. A fault in what the client
// sent is answered with a fatal alert before the error is returned; a client
// that does not speak TLS at all gets none.
func ServeKeyExchange(rw io.ReadWriter, cfg *ServerConfig) (*handshake.ClientHello, *Negotiated, error) {
	wr := record.NewWriter(rw)
	fail := func(err error) (*handshake.ClientHello, *Negotiated, error) {
		if shouldAlert(err) {
			wr.Write(record.Alert, record.MarshalAlert(record.LevelFatal, AlertFor(err)))
		}
		return nil, nil, err
	}

	rd := record.NewReader(rw)
	rd.Limit = record.MaxPlaintext
	msg, err := record.NewMessageReader(rd).Next()
	if err != nil {
		return fail(err)
	}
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
		return ch, nil, err
	}
	out, err := neg.Hello.Message()
	if err != nil {
		return ch, nil, err
	}
	if err := record.NewMessageWriter(wr).Write(out); err != nil {
		return ch, nil, err
	}
	if _, err := wr.Write(record.ChangeCipherSpec, []byte{1}); err != nil {
		return ch, nil, err
	}
	return ch, neg, nil
}

// shouldAlert reports whether an error is one to answer with an alert: a
// protocol fault by the peer, or ours. A client that does not speak TLS, an
// alert from the client, and a broken connection get none.
func shouldAlert(err error) bool {
	var re *record.Error
	var retry *RetryRequiredError
	if errors.As(err, &re) || errors.As(err, &retry) {
		return true
	}
	return false
}
