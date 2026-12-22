package tls13

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vasant18/Envelope/aead"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// maxUselessRecords is how many records without data a Read puts up with in a
// row: empty application data records, and handshake records after the
// handshake.
const maxUselessRecords = 16

// ConnectionState describes a connection whose handshake is done.
type ConnectionState struct {
	Version         uint16
	CipherSuite     uint16
	Group           uint16
	SignatureScheme uint16
	ServerName      string // a server: from the client's server_name; a client: what it asked for
	ALPN            string // the selected application protocol, "" if none
	ClientRandom    [32]byte

	// HelloRetryRequest says the server asked the client to send its hello
	// again, with a key share for another group.
	HelloRetryRequest bool

	// Resumed says the handshake used a session ticket: it had no Certificate
	// and no CertificateVerify, and the peer's certificates are those of the
	// session it resumed.
	Resumed bool

	// What the handshake cost: bytes read and written on the connection from
	// the first byte to the last of the handshake (session tickets that
	// follow it are not counted), and the time it took.
	HandshakeBytesIn  uint64
	HandshakeBytesOut uint64
	HandshakeTime     time.Duration

	// PeerCertificates is the chain the other side sent, leaf first, and
	// VerifiedChain the path from the leaf to a trusted certificate; both are
	// empty if the peer sent none (a client that was not asked, or declined)
	// or the chain was not verified.
	PeerCertificates []*x509.Certificate
	VerifiedChain    []*x509.Certificate
}

// Conn is one end of a TLS 1.3 connection. It is a net.Conn: the handshake
// runs on the first Read or Write (or on Handshake), and after it Read and
// Write carry application data. One goroutine may Read while another Writes.
type Conn struct {
	conn net.Conn
	cfg  *ServerConfig
	ccfg *ClientConfig // set on the client side

	hsOnce sync.Once
	hsErr  error
	state  atomic.Pointer[ConnectionState] // set when the handshake succeeds

	// rd and wr are the record layer; the handshake owns them until it ends.
	rd *record.Reader
	wr *record.Writer

	// The traffic secrets in force, and how many times each has been replaced
	// by a KeyUpdate. The read side is guarded by readMu, the write side by
	// writeMu.
	suite        keysched.Suite
	clientRandom []byte
	keyLog       *keysched.KeyLog
	isClient     bool
	updateAfter  uint64 // records per write key before an update of our own; 0: only at the cipher's limit

	readMu     sync.Mutex
	prd        *record.ProtectedReader
	readSecret []byte
	readGen    int
	pending    []byte // application data received and not yet read
	partial    []byte // the start of a handshake message after the handshake
	readErr    error  // sticky

	writeMu     sync.Mutex
	writeSecret []byte
	writeGen    int
	sealed      uint64 // records written under the current write key
	writeErr    error  // sticky

	closed atomic.Bool

	// What a client needs to turn a ticket into a session.
	resumptionMaster []byte

	bytesIn, bytesOut atomic.Uint64
	handshakeStart    time.Time
}

// meter counts the bytes that go through a connection, for the handshake's
// cost. The record layer reads and writes through it.
type meter struct {
	net.Conn
	c *Conn
}

func (m *meter) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	m.c.bytesIn.Add(uint64(n))
	return n, err
}

func (m *meter) Write(p []byte) (int, error) {
	n, err := m.Conn.Write(p)
	m.c.bytesOut.Add(uint64(n))
	return n, err
}

func (c *Conn) recordHandshakeStats(st *ConnectionState) {
	st.HandshakeBytesIn, st.HandshakeBytesOut = c.bytesIn.Load(), c.bytesOut.Load()
	st.HandshakeTime = time.Since(c.handshakeStart)
}

// Server wraps a connection for the server side. The handshake has not
// started; it runs on first use, so a slow client costs the caller nothing
// at accept time. Deadlines set on the underlying connection bound it.
func Server(conn net.Conn, cfg *ServerConfig) *Conn {
	c := &Conn{conn: conn, cfg: cfg.withDefaults()}
	c.rd = record.NewReader(&meter{conn, c})
	c.rd.Reuse = true // what a connection reads is copied or used before the next record
	c.wr = record.NewWriter(&meter{conn, c})
	return c
}

// ClientConn wraps a connection for the client side. The handshake runs on
// first use.
func ClientConn(conn net.Conn, cfg *ClientConfig) *Conn {
	c := &Conn{conn: conn, ccfg: cfg, isClient: true}
	c.rd = record.NewReader(&meter{conn, c})
	c.rd.Reuse = true // what a connection reads is copied or used before the next record
	c.wr = record.NewWriter(&meter{conn, c})
	return c
}

// Handshake runs the handshake if it has not run, and returns its result.
// Every later call returns the same result.
func (c *Conn) Handshake() error {
	c.hsOnce.Do(func() {
		c.handshakeStart = time.Now()
		// A handshake timeout is a deadline that is set only if the time runs
		// out, so a deadline the caller set is never replaced.
		var timer *time.Timer
		if d := c.handshakeTimeout(); d > 0 {
			timer = time.AfterFunc(d, func() { c.conn.SetDeadline(time.Unix(1, 0)) })
		}
		if c.ccfg != nil {
			c.hsErr = c.clientHandshake()
		} else {
			c.hsErr = c.serverHandshake()
		}
		if timer != nil && !timer.Stop() && c.hsErr == nil {
			// The deadline fired as the handshake ended: the connection is
			// unusable, and saying so now is better than a failure later.
			c.hsErr = errHandshakeTimeout
			c.state.Store(nil)
		}
	})
	return c.hsErr
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "tls13: the handshake did not finish in time" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return false }

var errHandshakeTimeout error = timeoutError{}

func (c *Conn) handshakeTimeout() time.Duration {
	if c.ccfg != nil {
		return c.ccfg.HandshakeTimeout
	}
	return c.cfg.HandshakeTimeout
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
	// Records that carry no data (empty ones, tickets) are legitimate in small
	// numbers; a peer that sends only those is wasting the reader's time.
	useless := 0
	for len(c.pending) == 0 && c.readErr == nil {
		if useless++; useless > maxUselessRecords {
			c.readErr = c.readFailure(&record.Error{Alert: record.UnexpectedMessage, Reason: "too many records with no data in a row"})
			break
		}
		err := c.readRecord()
		if isTimeout(err) {
			return 0, err // the reader keeps its place: a later Read carries on
		}
		c.readErr = err
	}
	if ae, ok := c.readErr.(*record.AlertError); ok && !ae.Closure() {
		// The peer ended the connection with a fatal alert: nothing more goes out.
		c.writeMu.Lock()
		if c.writeErr == nil {
			c.writeErr = ae
		}
		c.writeMu.Unlock()
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return 0, c.readErr
}

func isTimeout(err error) bool {
	if err == nil {
		return false // errors.As allocates, and almost every record has no error
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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
	case record.Handshake:
		if err := c.postHandshake(rec.Fragment); err != nil {
			return c.readFailure(err)
		}
		return nil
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
		if c.writeErr == nil {
			c.writeErr = err // a connection that ended in a fatal alert takes no more data
		}
		c.writeMu.Unlock()
	}
	return err
}

// Write sends p as application data, in as many records as it needs. Before a
// record that would take the write key past its limit, or past the number of
// records the config allows, it moves to the next key with a KeyUpdate.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	sent := 0
	for len(p) > 0 {
		if c.writeErr != nil {
			return sent, c.writeErr
		}
		if c.closed.Load() {
			return sent, net.ErrClosed
		}
		if c.mustUpdate() {
			if err := c.keyUpdateLocked(false); err != nil {
				return sent, err
			}
		}
		n := min(len(p), record.MaxPlaintext)
		k, err := c.wr.Write(record.ApplicationData, p[:n])
		sent += k
		if err != nil {
			c.writeErr = err
			return sent, err
		}
		c.sealed++
		p = p[n:]
	}
	if c.writeErr != nil && sent == 0 {
		return 0, c.writeErr
	}
	return sent, nil
}

// mustUpdate says whether the next record should be the last under this key:
// the config asked for a replacement after so many, or the cipher's own limit
// is near (the KeyUpdate message is a record too).
func (c *Conn) mustUpdate() bool {
	if c.updateAfter > 0 && c.sealed >= c.updateAfter {
		return true
	}
	limit := aead.RecordLimit(c.suite.ID)
	return limit != ^uint64(0) && c.sealed+2 >= limit
}

// KeyUpdate moves the write direction to a new key now, and with requestPeer
// asks the peer to move its own. Both happen on their own at the cipher's
// record limit; this is for a caller that wants it sooner.
func (c *Conn) KeyUpdate(requestPeer bool) error {
	if err := c.Handshake(); err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	return c.keyUpdateLocked(requestPeer)
}

// keyUpdateLocked sends a KeyUpdate under the current write key and moves to
// the next one (RFC 8446, section 4.6.3). The caller holds writeMu.
func (c *Conn) keyUpdateLocked(request bool) error {
	body := byte(0)
	if request {
		body = 1
	}
	msg := record.Message{Type: record.KeyUpdate, Body: []byte{body}}
	if _, err := c.wr.Write(record.Handshake, msg.Marshal()); err != nil {
		c.writeErr = err
		return err
	}
	next, err := keysched.NextTrafficSecret(c.suite, c.writeSecret)
	if err != nil {
		c.writeErr = err
		return err
	}
	prot, err := ProtectorFor(c.suite, next)
	if err != nil {
		c.writeErr = err
		return err
	}
	c.wr.Protect(prot)
	c.writeSecret, c.sealed = next, 0
	c.writeGen++
	if err := c.logTraffic(c.isClient, c.writeGen, next); err != nil {
		c.writeErr = err
		return err
	}
	return nil
}

// logTraffic writes a later traffic secret to the key log: the generation
// after the one the handshake logged. client says whose direction it is.
func (c *Conn) logTraffic(client bool, gen int, secret []byte) error {
	label := "SERVER_TRAFFIC_SECRET_"
	if client {
		label = "CLIENT_TRAFFIC_SECRET_"
	}
	return c.keyLog.Log(label+fmt.Sprint(gen), c.clientRandom, secret)
}

// startTraffic records the application secrets of a finished handshake and
// installs the protectors for them: read is the peer's direction.
func (c *Conn) startTraffic(suite keysched.Suite, write, read []byte, random []byte, log *keysched.KeyLog, updateAfter uint64) {
	c.suite, c.writeSecret, c.readSecret = suite, write, read
	c.clientRandom, c.keyLog, c.updateAfter = append([]byte(nil), random...), log, updateAfter
}

// CloseWrite sends close_notify, so the peer knows the data is complete, and
// leaves the connection open for reading what the peer still has to say.
// Writes after it fail.
func (c *Conn) CloseWrite() error {
	if err := c.Handshake(); err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.wr.Write(record.Alert, record.MarshalAlert(record.LevelWarning, record.CloseNotify))
	c.conn.SetWriteDeadline(time.Time{})
	c.writeErr = net.ErrClosed
	return err
}

// Close sends close_notify if CloseWrite has not, and closes the connection.
// It does not wait for the peer's close_notify.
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

// postHandshake takes handshake messages that arrive after the handshake: a
// client receives the tickets a server sends (kept in its session cache), and either side may receive a KeyUpdate. Anything else is
// out of place.
func (c *Conn) postHandshake(fragment []byte) error {
	if len(fragment) == 0 {
		return &record.Error{Alert: record.UnexpectedMessage, Reason: "an empty handshake record"}
	}
	c.partial = append(c.partial, fragment...)
	msgs, rest := record.SplitMessages(c.partial)
	if len(rest) >= record.MessageHeaderLen {
		if n := int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3]); n > record.DefaultMaxMessage {
			return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("a handshake message of %d bytes", n)}
		}
	}
	c.partial = append([]byte(nil), rest...)
	for i, m := range msgs {
		switch {
		case c.ccfg != nil && m.Type == record.NewSessionTicket:
			if err := c.takeTicket(m); err != nil {
				return err
			}
		case m.Type == record.KeyUpdate:
			// Nothing may follow it under the old key: not another message,
			// and not the start of one.
			if i != len(msgs)-1 || len(c.partial) != 0 {
				return &record.Error{Alert: record.UnexpectedMessage, Reason: "a KeyUpdate with more handshake data after it under the old key"}
			}
			if err := c.readKeyUpdate(m); err != nil {
				return err
			}
		default:
			return &record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("%s after the handshake, which this code does not handle", m.Type)}
		}
	}
	return nil
}

// readKeyUpdate moves the read direction to the next key, and if the peer
// asked for it answers with a KeyUpdate of its own.
func (c *Conn) readKeyUpdate(m record.Message) error {
	if len(m.Body) != 1 {
		return &record.Error{Alert: record.DecodeError, Reason: fmt.Sprintf("a KeyUpdate of %d bytes, want 1", len(m.Body))}
	}
	if m.Body[0] > 1 {
		return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("a KeyUpdate asking for %d", m.Body[0])}
	}
	next, err := keysched.NextTrafficSecret(c.suite, c.readSecret)
	if err != nil {
		return err
	}
	prot, err := ProtectorFor(c.suite, next)
	if err != nil {
		return err
	}
	c.prd = record.NewProtectedReader(c.rd, prot)
	c.readSecret = next
	c.readGen++
	if err := c.logTraffic(!c.isClient, c.readGen, next); err != nil {
		return err
	}
	if m.Body[0] == 1 {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.writeErr != nil {
			return nil
		}
		return c.keyUpdateLocked(false)
	}
	return nil
}

// takeTicket turns a NewSessionTicket into a session in the cache, if the
// client has one.
func (c *Conn) takeTicket(m record.Message) error {
	nst, err := handshake.ParseNewSessionTicket(m.Body)
	if err != nil {
		return err
	}
	cfg := c.ccfg
	if cfg.SessionCache == nil || cfg.ServerName == "" || nst.Lifetime == 0 || c.resumptionMaster == nil {
		return nil
	}
	st := c.state.Load()
	suite, ok := keysched.SuiteByID(st.CipherSuite)
	if !ok {
		return nil
	}
	psk, err := keysched.ResumptionPSK(suite, c.resumptionMaster, nst.Nonce)
	if err != nil {
		return err
	}
	now := time.Now()
	if cfg.Now != nil {
		now = cfg.Now()
	}
	cfg.SessionCache.Put(cfg.ServerName, &Session{
		ServerName:       cfg.ServerName,
		Suite:            st.CipherSuite,
		PSK:              psk,
		Ticket:           nst.Ticket,
		AgeAdd:           nst.AgeAdd,
		Lifetime:         min(time.Duration(nst.Lifetime)*time.Second, MaxTicketLifetime),
		Created:          now,
		ALPN:             st.ALPN,
		PeerCertificates: st.PeerCertificates,
		VerifiedChain:    st.VerifiedChain,
	})
	return nil
}
