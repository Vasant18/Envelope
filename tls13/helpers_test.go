package tls13

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// The CA and one server certificate per key kind are made once; RSA keys are
// slow to generate.
var (
	pkiOnce sync.Once
	pkiCA   *certs.CA
	pkiIDs  map[certs.KeyKind]*certs.Identity
)

func testPKI(t testing.TB) (*certs.CA, map[certs.KeyKind]*certs.Identity) {
	t.Helper()
	pkiOnce.Do(func() {
		now := time.Now()
		ca, err := certs.NewCA("Envelope test CA", now)
		if err != nil {
			panic(err)
		}
		pkiCA, pkiIDs = ca, map[certs.KeyKind]*certs.Identity{}
		for _, k := range []certs.KeyKind{certs.ECDSAP256, certs.ECDSAP384, certs.Ed25519, certs.RSA2048} {
			id, err := ca.IssueServer([]string{"localhost", "127.0.0.1"}, k, now, 24*time.Hour)
			if err != nil {
				panic(err)
			}
			pkiIDs[k] = id
		}
	})
	return pkiCA, pkiIDs
}

func testIdentity(t testing.TB) *certs.Identity {
	_, ids := testPKI(t)
	return ids[certs.ECDSAP256]
}

// serve runs a server handshake over an in-memory connection and returns the
// client's end, the server, and a channel that receives the handshake's result.
func serve(t *testing.T, cfg *ServerConfig) (net.Conn, *Conn, chan error) {
	t.Helper()
	clientEnd, serverEnd := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	clientEnd.SetDeadline(deadline)
	serverEnd.SetDeadline(deadline)
	srv := Server(serverEnd, cfg)
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	t.Cleanup(func() { clientEnd.Close(); serverEnd.Close() })
	return clientEnd, srv, done
}

func result(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the server handshake did not finish")
		return nil
	}
}

func alertOf(err error) (record.AlertDescription, bool) {
	var re *record.Error
	if errors.As(err, &re) {
		return re.Alert, true
	}
	var ce *CertificateError
	if errors.As(err, &ce) {
		return ce.Alert, true
	}
	return 0, false
}

// rawClient is an independent client for the tests: it does what a TLS 1.3
// client does, one step at a time, so a test can stop, or misbehave, at any
// step. It checks everything a real client checks of the server's flight.
type rawClient struct {
	t    *testing.T
	conn net.Conn
	rd   *record.Reader
	cl   *Client
	kx   *KeyExchange
	tx   *keysched.Transcript
	msgs *record.MessageReader

	clientHS, serverHS         *record.Protector
	clientApp, serverApp       *record.Protector // the keys after the handshake
	clientSecret, serverSecret []byte            // the traffic secrets behind them
	appReader                  *record.ProtectedReader

	flight [4]record.Message // EncryptedExtensions, Certificate, CertificateVerify, Finished
	leaf   *x509.Certificate
	finKey []byte
}

func newRawClient(t *testing.T, conn net.Conn) *rawClient {
	return &rawClient{t: t, conn: conn, rd: record.NewReader(conn)}
}

// sendHello sends a ClientHello, which mutate may first change.
func (c *rawClient) sendHello(cfg ClientConfig, mutate func(*handshake.ClientHello)) {
	c.t.Helper()
	cl, err := NewClient(cfg)
	if err != nil {
		c.t.Fatal(err)
	}
	if mutate != nil {
		mutate(cl.Hello)
	}
	msg, err := cl.Hello.Message()
	if err != nil {
		c.t.Fatal(err)
	}
	cl.raw = msg.Raw
	c.cl = cl
	if err := record.NewMessageWriter(record.NewWriter(c.conn)).Write(msg); err != nil {
		c.t.Fatal(err)
	}
}

// readServerHello reads the ServerHello and derives the handshake keys.
func (c *rawClient) readServerHello() {
	c.t.Helper()
	msg, err := record.NewMessageReader(c.rd).Next()
	if err != nil {
		c.t.Fatal(err)
	}
	sh, err := handshake.ParseServerHello(msg.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	if c.kx, err = c.cl.ProcessServerHello(sh); err != nil {
		c.t.Fatal(err)
	}
	c.tx = c.kx.Keys.Transcript
	if c.clientHS, c.serverHS, err = c.kx.Keys.Protectors(); err != nil {
		c.t.Fatal(err)
	}
	in := record.NewProtectedReader(c.rd, c.serverHS)
	in.AllowCompatCCS = true
	c.msgs = record.NewMessageReader(in)
}

// readFlight reads the server's four messages and checks them as a client
// must: the chain against the CA and the name, the signature, the Finished.
// It then derives the application keys.
func (c *rawClient) readFlight(pool *x509.CertPool, name string) {
	c.t.Helper()
	want := []record.HandshakeType{record.EncryptedExtensions, record.Certificate, record.CertificateVerify, record.Finished}
	for i, typ := range want {
		msg, err := c.msgs.Next()
		if err != nil {
			c.t.Fatalf("reading %s: %v", typ, err)
		}
		if msg.Type != typ {
			c.t.Fatalf("message %d is %s, want %s", i, msg.Type, typ)
		}
		c.flight[i] = msg
		switch typ {
		case record.Certificate:
			cert, err := handshake.ParseCertificate(msg.Body)
			if err != nil {
				c.t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(cert.Chain[0].DER)
			if err != nil {
				c.t.Fatal(err)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
				c.t.Fatalf("the certificate does not verify: %v", err)
			}
			c.leaf = leaf
		case record.CertificateVerify:
			cv, err := handshake.ParseCertificateVerify(msg.Body)
			if err != nil {
				c.t.Fatal(err)
			}
			if err := Verify(c.leaf.PublicKey, cv.Scheme, SignedContent(true, c.tx.Sum()), cv.Signature); err != nil {
				c.t.Fatalf("CertificateVerify: %v", err)
			}
		case record.Finished:
			key, err := keysched.FinishedKey(c.kx.Keys.Suite, c.kx.Keys.ServerSecret)
			if err != nil {
				c.t.Fatal(err)
			}
			if !bytes.Equal(msg.Body, keysched.FinishedVerifyData(c.kx.Keys.Suite, key, c.tx.Sum())) {
				c.t.Fatal("the server's Finished does not match the transcript")
			}
		}
		c.tx.Add(msg.Raw)
	}
	if err := c.msgs.AtBoundary(); err != nil {
		c.t.Fatal(err)
	}
	sched := c.kx.Keys.Schedule
	if err := sched.ExtractMaster(); err != nil {
		c.t.Fatal(err)
	}
	var err error
	c.clientSecret, c.serverSecret, err = sched.ApplicationTraffic(c.tx.Sum())
	if err != nil {
		c.t.Fatal(err)
	}
	suite := c.kx.Keys.Suite
	if c.clientApp, err = ProtectorFor(suite, c.clientSecret); err != nil {
		c.t.Fatal(err)
	}
	if c.serverApp, err = ProtectorFor(suite, c.serverSecret); err != nil {
		c.t.Fatal(err)
	}
	if c.finKey, err = keysched.FinishedKey(suite, c.kx.Keys.ClientSecret); err != nil {
		c.t.Fatal(err)
	}
	c.appReader = record.NewProtectedReader(c.rd, c.serverApp)
}

// finishedBody is the client's correct verify_data.
func (c *rawClient) finishedBody() []byte {
	return keysched.FinishedVerifyData(c.kx.Keys.Suite, c.finKey, c.tx.Sum())
}

// writer returns a record writer protecting under p.
func (c *rawClient) writer(p *record.Protector) *record.Writer {
	w := record.NewWriter(c.conn)
	w.Protect(p)
	return w
}

// finish sends the correct Finished under the client handshake key.
func (c *rawClient) finish() {
	c.t.Helper()
	m := handshake.FinishedMessage(c.finishedBody())
	if _, err := c.writer(c.clientHS).Write(record.Handshake, m.Raw); err != nil {
		c.t.Fatal(err)
	}
}

// handshake runs every client step to the end, with the correct messages.
func (c *rawClient) handshake(cfg ClientConfig, pool *x509.CertPool, name string) {
	c.t.Helper()
	c.sendHello(cfg, nil)
	c.readServerHello()
	c.readFlight(pool, name)
	c.finish()
}

// nextRecord reads the next record the server sent under its application keys.
func (c *rawClient) nextRecord() (record.Record, error) { return c.appReader.Read() }

// alertFromServer reads one record and returns the alert in it.
func (c *rawClient) alertFromServer() (*record.AlertError, error) {
	rec, err := c.nextRecord()
	if err != nil {
		return nil, err
	}
	if rec.Type != record.Alert {
		return nil, errors.New("not an alert: " + rec.Type.String())
	}
	return record.ParseAlert(rec.Fragment)
}

func asAlert(err error, target **record.AlertError) bool { return errors.As(err, target) }

func newLog(w io.Writer) *keysched.KeyLog { return keysched.NewKeyLog(w) }

func pipeConns(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// presetClient is a client whose hello and one key are given, so that a
// recorded handshake can be replayed through it.
func presetClient(hello *handshake.ClientHello, group uint16, priv *ecdh.PrivateKey, raw []byte, log *keysched.KeyLog) *Client {
	return &Client{
		Hello: hello, suites: hello.CipherSuites, raw: raw, log: log,
		sent:   []uint16{group},
		finish: map[uint16]func([]byte) ([]byte, error){group: func(serverShare []byte) ([]byte, error) { return agree(group, priv, serverShare) }},
	}
}
