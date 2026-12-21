package tls13

import (
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/record"
)

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// A read that times out leaves the connection as it was: the caller can
// extend the deadline and read on, even if the timeout came in the middle of a
// record.
func TestAReadTimeoutIsNotTheEndOfTheConnection(t *testing.T) {
	c, srv := established(t, nil)
	srv.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := srv.Read(make([]byte, 10)); !isTimeoutErr(err) {
		t.Fatalf("%v, want a timeout", err)
	}
	// Again, and then data arrives after the deadline is moved.
	if _, err := srv.Read(make([]byte, 10)); !isTimeoutErr(err) {
		t.Fatalf("%v, want a timeout again", err)
	}
	srv.SetReadDeadline(time.Now().Add(10 * time.Second))
	go c.writer(c.clientApp).Write(record.ApplicationData, []byte("late but whole"))
	buf := make([]byte, 14)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "late but whole" {
		t.Fatalf("%q %v", buf, err)
	}

	// A timeout in the middle of a record.
	rec, err := c.clientApp.Seal(record.ApplicationData, []byte("in two halves"), 0)
	if err != nil {
		t.Fatal(err)
	}
	raw := rec.Marshal()
	go c.conn.Write(raw[:3]) // part of the header
	srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := srv.Read(make([]byte, 20)); !isTimeoutErr(err) {
		t.Fatalf("%v, want a timeout in the middle of a header", err)
	}
	go c.conn.Write(raw[3:12]) // the rest of the header and a bit of the body
	srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := srv.Read(make([]byte, 20)); !isTimeoutErr(err) {
		t.Fatalf("%v, want a timeout in the middle of a body", err)
	}
	srv.SetReadDeadline(time.Now().Add(10 * time.Second))
	go c.conn.Write(raw[12:])
	buf = make([]byte, 13)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "in two halves" {
		t.Fatalf("%q %v", buf, err)
	}
}

// A write that times out corrupts the stream, since part of a record may
// have been sent: every later write fails the same way.
func TestAWriteTimeoutEndsWrites(t *testing.T) {
	_, srv := established(t, nil) // nobody reads, so a write on the unbuffered pipe cannot finish
	srv.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := srv.Write([]byte("nobody is listening")); !isTimeoutErr(err) {
		t.Fatalf("%v, want a timeout", err)
	}
	srv.SetWriteDeadline(time.Time{})
	if _, err := srv.Write([]byte("again")); !isTimeoutErr(err) {
		t.Errorf("the next write: %v, want the same timeout", err)
	}
}

func TestHandshakeTimeout(t *testing.T) {
	ca, ids := testPKI(t)

	t.Run("a client that says nothing", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256], HandshakeTimeout: 150 * time.Millisecond})
		start := time.Now()
		err := srv.Handshake()
		if !isTimeoutErr(err) {
			t.Fatalf("%v, want a timeout", err)
		}
		if d := time.Since(start); d < 100*time.Millisecond || d > 3*time.Second {
			t.Errorf("gave up after %v", d)
		}
	})

	t.Run("a server that says nothing", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		go io.Copy(io.Discard, b) // takes the ClientHello and stays quiet
		cl := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, HandshakeTimeout: 150 * time.Millisecond})
		if err := cl.Handshake(); !isTimeoutErr(err) {
			t.Fatalf("%v, want a timeout", err)
		}
	})

	t.Run("a handshake that finishes in time is not disturbed", func(t *testing.T) {
		client, server, cerr, serr := tcpPair(t, &ServerConfig{Identity: ids[certs.ECDSAP256], HandshakeTimeout: 5 * time.Second},
			&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, HandshakeTimeout: 5 * time.Second})
		if cerr != nil || serr != nil {
			t.Fatalf("%v %v", cerr, serr)
		}
		// Well after the timeout would have fired, the connection works.
		time.Sleep(50 * time.Millisecond)
		go client.Write([]byte("hello"))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("%q %v", buf, err)
		}
	})

	t.Run("a deadline the caller set is kept", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		b.SetDeadline(time.Now().Add(100 * time.Millisecond)) // shorter than the handshake timeout
		srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256], HandshakeTimeout: 10 * time.Second})
		start := time.Now()
		if err := srv.Handshake(); !isTimeoutErr(err) {
			t.Fatalf("%v", err)
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("the caller's deadline was replaced: gave up after %v", d)
		}
	})

	t.Run("no timeout by default", func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256]})
		done := make(chan error, 1)
		go func() { done <- srv.Handshake() }()
		select {
		case err := <-done:
			t.Fatalf("the handshake ended by itself: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		b.Close()
		<-done
	})
}

// After a fatal alert from the peer, or one of ours, writes fail; after a
// close_notify the other direction is still open.
func TestWritesAfterAnAlert(t *testing.T) {
	t.Run("the peer sends a fatal alert", func(t *testing.T) {
		c, srv := established(t, nil)
		go c.writer(c.clientApp).Write(record.Alert, record.MarshalAlert(record.LevelFatal, record.InternalError))
		if _, err := srv.Read(make([]byte, 1)); err == nil {
			t.Fatal("no error")
		}
		// Nobody reads on the other end, so a write that was attempted would
		// block until a deadline: it has to fail at once instead.
		srv.SetWriteDeadline(time.Now().Add(5 * time.Second))
		start := time.Now()
		if _, err := srv.Write([]byte("into the void")); err == nil || isTimeoutErr(err) || time.Since(start) > time.Second {
			t.Errorf("a write after the peer's fatal alert: %v after %v", err, time.Since(start))
		}
	})
	t.Run("we send a fatal alert", func(t *testing.T) {
		c, srv := established(t, nil)
		go func() { c.alertFromServer() }()
		go c.writer(c.clientHS).Write(record.ApplicationData, []byte("wrong key"))
		if _, err := srv.Read(make([]byte, 1)); err == nil {
			t.Fatal("no error")
		}
		srv.SetWriteDeadline(time.Now().Add(5 * time.Second))
		start := time.Now()
		if _, err := srv.Write([]byte("more")); err == nil || isTimeoutErr(err) || time.Since(start) > time.Second {
			t.Errorf("a write after our own fatal alert: %v after %v", err, time.Since(start))
		}
	})
	t.Run("the peer sends close_notify", func(t *testing.T) {
		c, srv := established(t, nil)
		go c.writer(c.clientApp).Write(record.Alert, record.MarshalAlert(record.LevelWarning, record.CloseNotify))
		if _, err := srv.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("%v", err)
		}
		go srv.Write([]byte("a last answer"))
		if rec, err := c.nextRecord(); err != nil || string(rec.Fragment) != "a last answer" {
			t.Errorf("%v %q", err, rec.Fragment)
		}
	})
	t.Run("user_canceled is a closure, not a failure", func(t *testing.T) {
		c, srv := established(t, nil)
		go func() {
			w := c.writer(c.clientApp)
			w.Write(record.Alert, record.MarshalAlert(record.LevelWarning, record.UserCanceled))
		}()
		if _, err := srv.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("%v", err)
		}
	})
}
