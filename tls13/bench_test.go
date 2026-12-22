package tls13

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
)

// memConn is one end of an in-memory connection with a buffer in each direction,
// so a handshake measures the CPU of the two ends and not the kernel's sockets.
type memConn struct {
	r, w *memPipe
}

// memPipe is a ring buffer: a batch of records can be written before any is read.
type memPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	start  int
	n      int
	closed bool
}

func newMemPipe(size int) *memPipe {
	p := &memPipe{buf: make([]byte, size)}
	p.cond = sync.NewCond(&p.mu)
	return p
}

// memPair is a connection with room for 16 KiB each way, enough for a handshake.
func memPair() (*memConn, *memConn) { return memPairSize(16 << 10) }

func memPairSize(size int) (*memConn, *memConn) {
	a, b := newMemPipe(size), newMemPipe(size)
	return &memConn{r: a, w: b}, &memConn{r: b, w: a}
}

func (c *memConn) Read(p []byte) (int, error) {
	r := c.r
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.n == 0 {
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	n := min(len(p), r.n)
	first := min(n, len(r.buf)-r.start)
	copy(p, r.buf[r.start:r.start+first])
	copy(p[first:n], r.buf[:n-first])
	r.start = (r.start + n) % len(r.buf)
	r.n -= n
	r.cond.Broadcast()
	return n, nil
}

func (c *memConn) Write(p []byte) (int, error) {
	w := c.w
	w.mu.Lock()
	defer w.mu.Unlock()
	written := 0
	for len(p) > 0 {
		for w.n == len(w.buf) && !w.closed {
			w.cond.Wait()
		}
		if w.closed {
			return written, io.ErrClosedPipe
		}
		at := (w.start + w.n) % len(w.buf)
		room := len(w.buf) - w.n
		n := min(len(p), room)
		first := min(n, len(w.buf)-at)
		copy(w.buf[at:at+first], p[:first])
		copy(w.buf[:n-first], p[first:n])
		w.n += n
		p = p[n:]
		written += n
		w.cond.Broadcast()
	}
	return written, nil
}

func (c *memConn) Close() error {
	for _, p := range []*memPipe{c.r, c.w} {
		p.mu.Lock()
		p.closed = true
		p.cond.Broadcast()
		p.mu.Unlock()
	}
	return nil
}

type memAddr struct{}

func (memAddr) Network() string { return "mem" }
func (memAddr) String() string  { return "mem" }

func (c *memConn) LocalAddr() net.Addr              { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

// A handshake of ours and Go's, over memory, for each key and group: the cost
// of both ends together.
func BenchmarkFullHandshake(b *testing.B) {
	ca, ids := testPKI(b)
	for _, kind := range []certs.KeyKind{certs.ECDSAP256, certs.Ed25519, certs.RSA2048} {
		for _, group := range []uint16{handshake.GroupX25519, handshake.GroupX25519MLKEM768} {
			name := fmt.Sprintf("%s/%s", kind, handshake.GroupName(group))
			b.Run("ours/"+name, func(b *testing.B) {
				scfg := &ServerConfig{Identity: ids[kind], Groups: []uint16{group}}
				ccfg := &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{group}}
				b.ReportAllocs()
				start := cpuTime()
				defer reportCPU(b, start)
				for i := 0; i < b.N; i++ {
					c, s := memPair()
					done := make(chan error, 1)
					go func() { done <- Server(s, scfg).Handshake() }()
					if err := ClientConn(c, ccfg).Handshake(); err != nil {
						b.Fatal(err)
					}
					if err := <-done; err != nil {
						b.Fatal(err)
					}
				}
			})
			curve := tls.X25519
			if group == handshake.GroupX25519MLKEM768 {
				curve = tls.X25519MLKEM768
			}
			b.Run("gotls/"+name, func(b *testing.B) {
				scfg := &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[kind])}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve}, SessionTicketsDisabled: true}
				ccfg := &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve}}
				b.ReportAllocs()
				start := cpuTime()
				defer reportCPU(b, start)
				for i := 0; i < b.N; i++ {
					c, s := memPair()
					done := make(chan error, 1)
					go func() { done <- tls.Server(s, scfg).Handshake() }()
					if err := tls.Client(c, ccfg).Handshake(); err != nil {
						b.Fatal(err)
					}
					if err := <-done; err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// A resumed handshake: no certificate chain to check and no signature to make.
func BenchmarkResumedHandshake(b *testing.B) {
	ca, ids := testPKI(b)
	b.Run("ours", func(b *testing.B) {
		key, _ := NewTicketKey()
		scfg := &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{key}, Groups: []uint16{handshake.GroupX25519}}
		cache := NewSessionCache()
		ccfg := &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Groups: []uint16{handshake.GroupX25519}, SessionCache: cache}
		run := func() (resumed bool) {
			c, s := memPair()
			done := make(chan error, 1)
			go func() {
				srv := Server(s, scfg)
				err := srv.Handshake()
				srv.Write([]byte("x"))
				done <- err
			}()
			cl := ClientConn(c, ccfg)
			if err := cl.Handshake(); err != nil {
				b.Fatal(err)
			}
			io.ReadFull(cl, make([]byte, 1)) // takes the ticket that comes before it
			if err := <-done; err != nil {
				b.Fatal(err)
			}
			return cl.ConnectionState().Resumed
		}
		run()
		b.ReportAllocs()
		b.ResetTimer()
		start := cpuTime()
		defer reportCPU(b, start)
		for i := 0; i < b.N; i++ {
			if !run() {
				b.Fatal("not resumed")
			}
		}
	})
	b.Run("gotls", func(b *testing.B) {
		scfg := &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
		ccfg := &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
		run := func() (resumed bool) {
			c, s := memPair()
			done := make(chan error, 1)
			go func() {
				srv := tls.Server(s, scfg)
				err := srv.Handshake()
				srv.Write([]byte("x"))
				done <- err
			}()
			cl := tls.Client(c, ccfg)
			if err := cl.Handshake(); err != nil {
				b.Fatal(err)
			}
			io.ReadFull(cl, make([]byte, 1))
			if err := <-done; err != nil {
				b.Fatal(err)
			}
			return cl.ConnectionState().DidResume
		}
		run()
		b.ReportAllocs()
		b.ResetTimer()
		start := cpuTime()
		defer reportCPU(b, start)
		for i := 0; i < b.N; i++ {
			if !run() {
				b.Fatal("not resumed")
			}
		}
	})
}

// Bulk data through one connection over memory, in 16 KiB writes. The records of
// a batch are written first and read after, in one goroutine, so what is timed is
// the record layer and the cipher and not goroutines waking each other; write and
// read are timed apart.
func BenchmarkThroughput(b *testing.B) {
	ca, ids := testPKI(b)
	payload := make([]byte, 16<<10)
	connect := func(b *testing.B, suite uint16) (io.ReadWriter, io.ReadWriter) {
		c, s := memPairSize(4 << 20)
		scfg := &ServerConfig{Identity: ids[certs.ECDSAP256], CipherSuites: []uint16{suite}, Groups: []uint16{handshake.GroupX25519}}
		ccfg := &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, CipherSuites: []uint16{suite}, Groups: []uint16{handshake.GroupX25519}}
		srv, cl := Server(s, scfg), ClientConn(c, ccfg)
		done := make(chan error, 1)
		go func() { done <- srv.Handshake() }()
		if err := cl.Handshake(); err != nil {
			b.Fatal(err)
		}
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		return cl, srv
	}
	goConnect := func(b *testing.B) (io.ReadWriter, io.ReadWriter) {
		c, s := memPairSize(4 << 20)
		scfg := &tls.Config{Certificates: []tls.Certificate{goCertificate(ids[certs.ECDSAP256])}, MinVersion: tls.VersionTLS13, CipherSuites: nil}
		ccfg := &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13}
		srv, cl := tls.Server(s, scfg), tls.Client(c, ccfg)
		done := make(chan error, 1)
		go func() { done <- srv.Handshake() }()
		if err := cl.Handshake(); err != nil {
			b.Fatal(err)
		}
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		return cl, srv
	}
	type impl struct {
		name string
		dial func(b *testing.B) (io.ReadWriter, io.ReadWriter)
	}
	var impls []impl
	for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
		impls = append(impls, impl{"ours/" + suiteName(suite), func(b *testing.B) (io.ReadWriter, io.ReadWriter) { return connect(b, suite) }})
	}
	impls = append(impls, impl{"gotls/default", goConnect})
	for _, im := range impls {
		for _, dir := range []string{"write", "read"} {
			b.Run(dir+"/"+im.name, func(b *testing.B) {
				w, r := im.dial(b)
				const batch = 128
				buf := make([]byte, len(payload)*batch)
				b.SetBytes(int64(len(payload)))
				b.ReportAllocs()
				b.ResetTimer()
				for done := 0; done < b.N; done += batch {
					n := min(batch, b.N-done)
					if dir == "read" {
						b.StopTimer()
					}
					for i := 0; i < n; i++ {
						if _, err := w.Write(payload); err != nil {
							b.Fatal(err)
						}
					}
					if dir == "read" {
						b.StartTimer()
					} else {
						b.StopTimer()
					}
					if _, err := io.ReadFull(r, buf[:n*len(payload)]); err != nil {
						b.Fatal(err)
					}
					if dir == "write" {
						b.StartTimer()
					}
				}
			})
		}
	}
}

// cpuTime is the CPU time this process has used, user and system.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// reportCPU adds the CPU time per operation to the result. The time of a
// handshake over memory is mostly goroutines waking each other, so the CPU time
// is the better measure of the work: both ends together.
func reportCPU(b *testing.B, start time.Duration) {
	b.ReportMetric(float64(cpuTime()-start)/float64(b.N), "cpu-ns/op")
}
