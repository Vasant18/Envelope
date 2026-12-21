package tls13

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/record"
)

// established completes a handshake with the raw client and returns both ends.
func established(t *testing.T, cfg *ServerConfig) (*rawClient, *Conn) {
	t.Helper()
	ca, _ := testPKI(t)
	if cfg == nil {
		cfg = &ServerConfig{}
	}
	if cfg.Identity == nil {
		cfg.Identity = testIdentity(t)
	}
	client, srv, done := serve(t, cfg)
	c := newRawClient(t, client)
	c.handshake(ClientConfig{ServerName: "localhost"}, ca.Pool(), "localhost")
	if err := result(t, done); err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func readAll(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return b
}

func TestReadReturnsDataAcrossRecordsInOrder(t *testing.T) {
	c, srv := established(t, nil)
	w := c.writer(c.clientApp)
	go func() {
		for _, part := range []string{"alpha ", "", "beta ", "gamma"} {
			if part == "" {
				// A record with no content is allowed and carries nothing.
				rec, _ := c.clientApp.Seal(record.ApplicationData, nil, 0)
				c.conn.Write(rec.Marshal())
				continue
			}
			w.Write(record.ApplicationData, []byte(part))
		}
	}()
	if got := readAll(t, srv, len("alpha beta gamma")); string(got) != "alpha beta gamma" {
		t.Errorf("%q", got)
	}
}

func TestReadWithASmallBufferDrainsARecordAcrossCalls(t *testing.T) {
	c, srv := established(t, nil)
	go c.writer(c.clientApp).Write(record.ApplicationData, []byte("0123456789"))
	var got []byte
	one := make([]byte, 1)
	for len(got) < 10 {
		n, err := srv.Read(one)
		if err != nil || n != 1 {
			t.Fatalf("%d %v", n, err)
		}
		got = append(got, one...)
	}
	if string(got) != "0123456789" {
		t.Errorf("%q", got)
	}
	if n, err := srv.Read(nil); n != 0 || err != nil {
		t.Errorf("a read into nothing: %d %v", n, err)
	}
}

func TestLargeWritesAreSplitIntoRecords(t *testing.T) {
	c, srv := established(t, nil)
	data := bytes.Repeat([]byte("0123456789abcdef"), 5000) // 80000 bytes
	go srv.Write(data)
	var got []byte
	var sizes []int
	for len(got) < len(data) {
		rec, err := c.nextRecord()
		if err != nil || rec.Type != record.ApplicationData {
			t.Fatalf("%v %v", err, rec.Type)
		}
		sizes = append(sizes, len(rec.Fragment))
		got = append(got, rec.Fragment...)
	}
	if !bytes.Equal(got, data) {
		t.Error("data changed")
	}
	for _, n := range sizes[:len(sizes)-1] {
		if n != record.MaxPlaintext {
			t.Errorf("record of %d bytes, want %d", n, record.MaxPlaintext)
		}
	}
	if len(sizes) != 5 {
		t.Errorf("%d records, want 5", len(sizes))
	}
}

func TestCloseNotifyEndsTheStreamCleanly(t *testing.T) {
	t.Run("from the client", func(t *testing.T) {
		c, srv := established(t, nil)
		go func() {
			w := c.writer(c.clientApp)
			w.Write(record.ApplicationData, []byte("last words"))
			w.Write(record.Alert, record.MarshalAlert(record.LevelWarning, record.CloseNotify))
		}()
		if got := readAll(t, srv, 10); string(got) != "last words" {
			t.Errorf("%q", got)
		}
		if n, err := srv.Read(make([]byte, 4)); n != 0 || err != io.EOF {
			t.Errorf("%d %v, want io.EOF", n, err)
		}
		// The end is sticky.
		if _, err := srv.Read(make([]byte, 4)); err != io.EOF {
			t.Errorf("a second read: %v", err)
		}
	})
	t.Run("from the server", func(t *testing.T) {
		c, srv := established(t, nil)
		go func() {
			srv.Write([]byte("bye"))
			srv.Close()
		}()
		rec, err := c.nextRecord()
		if err != nil || string(rec.Fragment) != "bye" {
			t.Fatalf("%v %q", err, rec.Fragment)
		}
		a, err := c.alertFromServer()
		if err != nil || a.Level != record.LevelWarning || a.Description != record.CloseNotify {
			t.Fatalf("%+v %v", a, err)
		}
		// Then the connection is closed.
		if _, err := c.nextRecord(); err == nil {
			t.Error("a record after close_notify and close")
		}
	})
}

func TestAStreamThatEndsWithoutCloseNotifyIsTruncated(t *testing.T) {
	c, srv := established(t, nil)
	go func() {
		c.writer(c.clientApp).Write(record.ApplicationData, []byte("cut"))
		c.conn.Close()
	}()
	readAll(t, srv, 3)
	if _, err := srv.Read(make([]byte, 4)); err != io.ErrUnexpectedEOF {
		t.Errorf("%v, want io.ErrUnexpectedEOF", err)
	}
}

func TestPostHandshakeFaults(t *testing.T) {
	cases := []struct {
		name string
		send func(c *rawClient)
		want record.AlertDescription
		peer bool // the peer's own alert, not answered
	}{
		{"a record that does not authenticate", func(c *rawClient) {
			rec, _ := c.clientApp.Seal(record.ApplicationData, []byte("tampered"), 0)
			rec.Fragment[3] ^= 1
			c.conn.Write(rec.Marshal())
		}, record.BadRecordMAC, false},
		{"a replayed record", func(c *rawClient) {
			rec, _ := c.clientApp.Seal(record.ApplicationData, []byte("once"), 0)
			c.conn.Write(rec.Marshal())
			c.conn.Write(rec.Marshal())
		}, record.BadRecordMAC, false},
		{"records out of order", func(c *rawClient) {
			first, _ := c.clientApp.Seal(record.ApplicationData, []byte("first"), 0)
			second, _ := c.clientApp.Seal(record.ApplicationData, []byte("second"), 0)
			c.conn.Write(second.Marshal())
			c.conn.Write(first.Marshal())
		}, record.BadRecordMAC, false},
		{"the handshake key again", func(c *rawClient) {
			c.writer(c.clientHS).Write(record.ApplicationData, []byte("old key"))
		}, record.BadRecordMAC, false},
		{"a plaintext record", func(c *rawClient) {
			record.NewWriter(c.conn).Write(record.ApplicationData, []byte("plain"))
		}, record.BadRecordMAC, false},
		{"a handshake message", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, record.Message{Type: record.NewSessionTicket, Body: make([]byte, 20)}.Marshal())
		}, record.UnexpectedMessage, false},
		{"a second Finished", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, []byte{20, 0, 0, 0})
		}, record.UnexpectedMessage, false},
		{"a change_cipher_spec", func(c *rawClient) {
			record.NewWriter(c.conn).Write(record.ChangeCipherSpec, []byte{1})
		}, record.UnexpectedMessage, false},
		{"a fatal alert", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Alert, record.MarshalAlert(record.LevelFatal, record.InternalError))
		}, record.InternalError, true},
		{"an alert of the wrong size", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Alert, []byte{1})
		}, record.DecodeError, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, srv := established(t, nil)
			// An in-memory pipe has no buffer, so the alert the server writes
			// from inside Read needs a reader already waiting.
			type got struct {
				a   *record.AlertError
				err error
			}
			alert := make(chan got, 1)
			if !tc.peer {
				go func() {
					a, err := c.alertFromServer()
					alert <- got{a, err}
				}()
			}
			go tc.send(c)
			buf := make([]byte, 16)
			var err error
			for err == nil { // a good record may come first; it reads fine
				_, err = srv.Read(buf)
			}
			if tc.peer {
				var ae *record.AlertError
				if !errors.As(err, &ae) || ae.Description != tc.want {
					t.Fatalf("%v", err)
				}
				return
			}
			if d, ok := alertOf(err); !ok || d != tc.want {
				t.Fatalf("%v, want alert %s", err, tc.want)
			}
			if g := <-alert; g.err != nil || g.a.Level != record.LevelFatal || g.a.Description != tc.want {
				t.Errorf("the client received %+v (%v)", g.a, g.err)
			}
			// The error is sticky: the connection is finished.
			if _, again := srv.Read(buf); again == nil {
				t.Error("a read after a fatal fault succeeded")
			}
		})
	}
}

func TestPaddingMakesRecordsOfDifferentContentTheSameSize(t *testing.T) {
	c, srv := established(t, &ServerConfig{PadBlock: 128})
	go func() {
		for _, n := range []int{1, 5, 40, 100} {
			srv.Write(bytes.Repeat([]byte{'x'}, n))
		}
	}()
	for _, n := range []int{1, 5, 40, 100} {
		rec, err := c.rd.Read()
		if err != nil {
			t.Fatal(err)
		}
		// The sealed record is the padded content, its type byte and the tag.
		if len(rec.Fragment) != 128+16 {
			t.Errorf("a %d-byte write went out as a %d-byte record, want %d", n, len(rec.Fragment), 128+16)
		}
		typ, content, err := c.serverApp.Open(rec)
		if err != nil || typ != record.ApplicationData || len(content) != n {
			t.Errorf("%v %v %d", err, typ, len(content))
		}
	}
}

func TestReadAndWriteMayRunTogether(t *testing.T) {
	c, srv := established(t, nil)
	const writers, each, chunk = 4, 50, 700
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				srv.Write(bytes.Repeat([]byte{byte('a' + i)}, chunk))
			}
		}()
	}
	// The client reads everything the server wrote while sending to it.
	cw := c.writer(c.clientApp)
	go func() {
		for j := 0; j < 100; j++ {
			cw.Write(record.ApplicationData, []byte("ping"))
		}
	}()
	go io.CopyN(io.Discard, srv, 400)

	counts := map[byte]int{}
	total := 0
	for total < writers*each*chunk {
		rec, err := c.nextRecord()
		if err != nil {
			t.Fatal(err)
		}
		// A write is never split by another's data: each record is one writer's.
		for _, b := range rec.Fragment {
			counts[b]++
		}
		if len(rec.Fragment) > 0 && len(bytes.Trim(rec.Fragment, string(rec.Fragment[:1]))) != 0 {
			t.Fatal("two writers' data share a record")
		}
		total += len(rec.Fragment)
	}
	wg.Wait()
	for i := 0; i < writers; i++ {
		if counts[byte('a'+i)] != each*chunk {
			t.Errorf("writer %d: %d bytes arrived, want %d", i, counts[byte('a'+i)], each*chunk)
		}
	}
}

func TestCloseIsSafeAtAnyPoint(t *testing.T) {
	t.Run("twice, and writes after it fail", func(t *testing.T) {
		c, srv := established(t, nil)
		go io.Copy(io.Discard, c.conn)
		if err := srv.Close(); err != nil {
			t.Fatal(err)
		}
		if err := srv.Close(); err != nil {
			t.Errorf("the second close: %v", err)
		}
		if _, err := srv.Write([]byte("x")); err == nil {
			t.Error("a write after close succeeded")
		}
		if _, err := srv.Read(make([]byte, 1)); err == nil {
			t.Error("a read after close succeeded")
		}
	})
	t.Run("during the handshake", func(t *testing.T) {
		clientEnd, serverEnd := net.Pipe()
		defer clientEnd.Close()
		srv := Server(serverEnd, &ServerConfig{Identity: testIdentity(t)})
		done := make(chan error, 1)
		go func() { done <- srv.Handshake() }()
		time.Sleep(50 * time.Millisecond)
		srv.Close()
		select {
		case err := <-done:
			if err == nil {
				t.Error("a handshake finished on a closed connection")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not end a handshake in progress")
		}
	})
	t.Run("before any use", func(t *testing.T) {
		_, serverEnd := net.Pipe()
		srv := Server(serverEnd, &ServerConfig{Identity: testIdentity(t)})
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
	})
}

func TestConnectionStateIsEmptyUntilTheHandshakeSucceeds(t *testing.T) {
	_, serverEnd := net.Pipe()
	srv := Server(serverEnd, &ServerConfig{Identity: &certs.Identity{}})
	if st := srv.ConnectionState(); st.CipherSuite != 0 || st.Version != 0 {
		t.Errorf("%+v", st)
	}
}

func TestServerKeyLogHoldsAllFourSecrets(t *testing.T) {
	var log bytes.Buffer
	established(t, &ServerConfig{KeyLog: newLog(&log)})
	lines := bytes.Split(bytes.TrimSpace(log.Bytes()), []byte("\n"))
	if len(lines) != 4 {
		t.Fatalf("%d lines:\n%s", len(lines), log.Bytes())
	}
	for i, label := range []string{"CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"} {
		if !bytes.HasPrefix(lines[i], []byte(label+" ")) {
			t.Errorf("line %d: %s", i, lines[i])
		}
	}
}

func TestCloseWriteSaysDoneOnceAndLeavesReadingOpen(t *testing.T) {
	c, srv := established(t, nil)
	go func() {
		srv.Write([]byte("last"))
		srv.CloseWrite()
		srv.CloseWrite() // saying it twice is harmless and silent
		srv.Close()      // so is closing afterwards
	}()
	rec, err := c.nextRecord()
	if err != nil || string(rec.Fragment) != "last" {
		t.Fatalf("%v %q", err, rec.Fragment)
	}
	a, err := c.alertFromServer()
	if err != nil || a.Description != record.CloseNotify {
		t.Fatalf("%+v %v", a, err)
	}
	// No second close_notify follows.
	if _, err := c.nextRecord(); err == nil {
		t.Error("a record after close_notify")
	}
	if _, err := srv.Write([]byte("more")); err == nil {
		t.Error("a write after CloseWrite succeeded")
	}
}

func TestCloseWriteLeavesTheReadSideOpen(t *testing.T) {
	c, srv := established(t, nil)
	go srv.CloseWrite()
	if a, err := c.alertFromServer(); err != nil || a.Description != record.CloseNotify {
		t.Fatalf("%+v %v", a, err)
	}
	go c.writer(c.clientApp).Write(record.ApplicationData, []byte("still heard"))
	buf := make([]byte, 11)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "still heard" {
		t.Fatalf("%q %v", buf, err)
	}
}
