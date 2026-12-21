package attack

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/record"
	"github.com/Vasant18/Envelope/tls13"
)

// Env is what every scenario starts from: a certificate authority the client
// trusts and a server certificate it signed, for "localhost".
type Env struct {
	CA       *certs.CA
	Identity *certs.Identity
}

// NewEnv makes a fresh authority and server certificate.
func NewEnv() (*Env, error) {
	ca, err := certs.NewCA("Attack lab CA", time.Now())
	if err != nil {
		return nil, err
	}
	id, err := ca.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		return nil, err
	}
	return &Env{CA: ca, Identity: id}, nil
}

func (e *Env) ClientConfig() *tls13.ClientConfig {
	return &tls13.ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{e.CA.Cert}}
}

func (e *Env) ServerConfig() *tls13.ServerConfig {
	return &tls13.ServerConfig{Identity: e.Identity}
}

// Verdict is how a scenario ended.
type Verdict int

const (
	// Stopped: the protocol caught the attack.
	Stopped Verdict = iota + 1
	// NotStopped: it worked, and the notes say why TLS cannot help here.
	NotStopped
	// Partly: some of what the attacker wanted is out of reach and some is not.
	Partly
)

func (v Verdict) String() string {
	switch v {
	case Stopped:
		return "STOPPED"
	case NotStopped:
		return "NOT STOPPED"
	case Partly:
		return "PARTLY STOPPED"
	}
	return "?"
}

// Result is what happened, line by line, and how it ended.
type Result struct {
	Verdict Verdict
	Steps   []string
}

func (r *Result) step(who, format string, args ...any) {
	r.Steps = append(r.Steps, fmt.Sprintf("%-9s %s", who+":", fmt.Sprintf(format, args...)))
}

// Scenario is one attack.
type Scenario struct {
	Name   string
	Title  string
	Attack string // what the attacker does
	Why    string // what stops it, or why nothing does
	Run    func(*Env) (*Result, error)
}

// session runs both handshakes through a relay. The hook may interfere with
// the handshake itself; if it does, an end that fails is reported in cerr and
// serr and the connections are still returned. The hook is made by a function
// that is given the session, so that it can ask whether the handshake is over
// (armed: the relay cannot tell from outside, since the last handshake record
// and the first data record look alike) and reach the relay.
type session struct {
	client, server *tls13.Conn
	relay          *Relay
	cerr, serr     error
	armed          atomic.Bool
}

// arm says the handshake is over: from now on the attack begins.
func (s *session) arm() { s.armed.Store(true) }

func (e *Env) session(makeHook func(*session) Hook, ccfg *tls13.ClientConfig, scfg *tls13.ServerConfig) *session {
	if ccfg == nil {
		ccfg = e.ClientConfig()
	}
	if scfg == nil {
		scfg = e.ServerConfig()
	}
	s := &session{}
	var hook Hook
	if makeHook != nil {
		hook = makeHook(s)
	}
	cEnd, sEnd, relay := NewRelay(hook)
	s.relay = relay
	s.client, s.server = tls13.ClientConn(cEnd, ccfg), tls13.Server(sEnd, scfg)
	serr := make(chan error, 1)
	go func() {
		err := s.server.Handshake()
		if err != nil {
			sEnd.Close()
		}
		serr <- err
	}()
	s.cerr = s.client.Handshake()
	if s.cerr != nil {
		cEnd.Close()
	}
	s.serr = <-serr
	return s
}

func (s *session) ok() bool { return s.cerr == nil && s.serr == nil }

func (s *session) close() {
	s.relay.Close()
}

// say describes an error the way a reader wants to see it: the alert it
// carries, if any.
func say(err error) string {
	if err == nil {
		return "no error"
	}
	var re *record.Error
	var ae *record.AlertError
	var ce *tls13.CertificateError
	switch {
	case errors.As(err, &ce):
		return fmt.Sprintf("%v (alert %s)", ce.Err, ce.Alert)
	case errors.As(err, &re):
		return fmt.Sprintf("%s (alert %s)", re.Reason, re.Alert)
	case errors.As(err, &ae):
		return fmt.Sprintf("the peer's alert %s", ae.Description)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "the stream ended without close_notify (truncated)"
	case errors.Is(err, io.EOF):
		return "a clean end of stream (close_notify)"
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "nothing arrived (timeout)"
	}
	return strings.TrimPrefix(err.Error(), "record: ")
}

// readAll reads until an error or n bytes, returning the data and the error.
func readN(c *tls13.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	got := 0
	for got < n {
		k, err := c.Read(buf[got:])
		got += k
		if err != nil {
			return buf[:got], err
		}
	}
	return buf, nil
}
