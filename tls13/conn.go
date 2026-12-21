package tls13

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vasant18/Envelope/record"
)

// ConnectionState describes a connection whose handshake is done.
type ConnectionState struct {
	Version         uint16
	CipherSuite     uint16
	Group           uint16
	SignatureScheme uint16
	ServerName      string // from the client's server_name extension
	ALPN            string // the selected application protocol, "" if none
	ClientRandom    [32]byte
}

// Conn is the server side of a TLS 1.3 connection. It is a net.Conn: the
// handshake runs on the first Read or Write (or on Handshake), and after it
// Read and Write carry application data. One goroutine may Read while
// another Writes.
type Conn struct {
	conn net.Conn
	cfg  *ServerConfig

	hsOnce sync.Once
	hsErr  error
	state  atomic.Pointer[ConnectionState] // set when the handshake succeeds

	// rd and wr are the record layer; the handshake owns them until it ends.
	rd *record.Reader
	wr *record.Writer

	readMu  sync.Mutex
	prd     *record.ProtectedReader
	pending []byte // application data received and not yet read
	readErr error  // sticky

	writeMu  sync.Mutex
	writeErr error // sticky

	closed atomic.Bool
}

// Server wraps a connection for the server side. The handshake has not
// started; it runs on first use, so a slow client costs the caller nothing
// at accept time. Deadlines set on the underlying connection bound it.
func Server(conn net.Conn, cfg *ServerConfig) *Conn {
	c := &Conn{conn: conn, cfg: cfg.withDefaults()}
	c.rd = record.NewReader(conn)
	c.wr = record.NewWriter(conn)
	return c
}

// Handshake runs the handshake if it has not run, and returns its result.
// Every later call returns the same result.
func (c *Conn) Handshake() error {
	c.hsOnce.Do(func() { c.hsErr = c.serverHandshake() })
	return c.hsErr
}

// ConnectionState returns what the handshake negotiated; it is empty until
// the handshake has succeeded.
func (c *Conn) ConnectionState() ConnectionState {
	if st := c.state.Load(); st != nil {
		return *st
	}
	return ConnectionState{}
}

// sendAlert sends a fatal alert under whatever protection is current.
func (c *Conn) sendAlert(d record.AlertDescription) {
	c.wr.Write(record.Alert, record.MarshalAlert(record.LevelFatal, d))
}

// Read returns application data. A close_notify from the peer ends it with
// io.EOF; a connection that ends without one is io.ErrUnexpectedEOF, so a
// truncated stream is never mistaken for a complete one.
func (c *Conn) Read(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 && c.readErr == nil {
		c.readErr = c.readRecord()
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return 0, c.readErr
}

// readRecord reads one record into pending, or returns why the stream ended.
func (c *Conn) readRecord() error {
	rec, err := c.prd.Read()
	if err != nil {
		return c.readFailure(err)
	}
	switch rec.Type {
	case record.ApplicationData:
		c.pending = rec.Fragment
		return nil
	case record.Alert:
		a, err := record.ParseAlert(rec.Fragment)
		if err != nil {
			return c.readFailure(err)
		}
		if a.Closure() {
			return io.EOF
		}
		return a
	default:
		return c.readFailure(&record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s record after the handshake, which this server does not handle", rec.Type)})
	}
}

// readFailure answers a protocol fault with its alert, and turns an end of
// the stream inside a record or without close_notify into an error that says
// so.
func (c *Conn) readFailure(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	if shouldAlert(err) {
		c.writeMu.Lock()
		c.sendAlert(AlertFor(err))
		c.writeMu.Unlock()
	}
	return err
}

// Write sends p as application data, in as many records as it needs.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.wr.Write(record.ApplicationData, p)
	if err != nil {
		c.writeErr = err
	}
	return n, err
}

// Close sends close_notify, so the peer knows the data is complete, and
// closes the connection. It does not wait for the peer's close_notify.
func (c *Conn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.state.Load() != nil {
		c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		c.writeMu.Lock()
		if c.writeErr == nil {
			c.wr.Write(record.Alert, record.MarshalAlert(record.LevelWarning, record.CloseNotify))
		}
		c.writeMu.Unlock()
	}
	return c.conn.Close()
}

func (c *Conn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

var _ net.Conn = (*Conn)(nil)

type listener struct {
	net.Listener
	cfg *ServerConfig
}

// Listen makes a listener whose connections are TLS servers. Accept returns
// at once; each connection's handshake runs on its first Read or Write.
func Listen(inner net.Listener, cfg *ServerConfig) net.Listener {
	return &listener{Listener: inner, cfg: cfg}
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Server(c, l.cfg), nil
}
