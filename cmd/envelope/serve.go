package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/tls13"
)

// runServe is a TLS 1.3 server that speaks HTTP/1.1: the handshake and every
// record are this project's own code, and net/http only reads requests and
// writes responses on top of the connection.
func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:17706", "address to listen on")
	certFile := fs.String("cert", "", "server certificate chain, PEM (from envelope ca)")
	keyFile := fs.String("key", "", "server private key, PEM (from envelope ca)")
	suites := fs.String("suites", "aes128,aes256,chacha", "cipher suites in order of preference")
	groups := fs.String("groups", "x25519mlkem768,p256mlkem768,x25519,p256", "key exchange groups in order of preference: x25519mlkem768, p256mlkem768 (post-quantum hybrids), x25519, p256")
	padBlock := fs.Int("padblock", 0, "pad every record to a multiple of this many bytes (0: no padding)")
	timeout := fs.Duration("timeout", 10*time.Second, "how long a client may take to finish the handshake")
	clientCA := fs.String("clientca", "", "PEM file of the CAs client certificates are checked against (mutual TLS)")
	clientAuth := fs.String("clientauth", "", "ask clients for a certificate: request or require (needs -clientca)")
	tickets := fs.Bool("tickets", true, "give clients session tickets, so a later connection can resume (a new ticket key at every start)")
	ticketLife := fs.Duration("ticketlife", 24*time.Hour, "how long a session ticket is good for (at most 7 days)")
	keylog := fs.String("keylog", os.Getenv("SSLKEYLOGFILE"), "append the traffic secrets to this file, in the format Wireshark reads (default: $SSLKEYLOGFILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *certFile == "" || *keyFile == "" {
		return errors.New("usage: envelope serve -cert server.pem -key server.key [-listen addr] [-suites ...] [-groups ...] [-keylog file]\n  make the files with: envelope ca -dir certs")
	}
	id, err := certs.LoadIdentity(*certFile, *keyFile)
	if err != nil {
		return err
	}
	cfg := &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}, PadBlock: *padBlock}
	if cfg.CipherSuites, err = parseSuites(*suites); err != nil {
		return err
	}
	if cfg.Groups, err = parseGroups(*groups); err != nil {
		return err
	}
	if *tickets {
		key, err := tls13.NewTicketKey()
		if err != nil {
			return err
		}
		cfg.SessionTickets, cfg.TicketKeys, cfg.TicketLifetime = true, []tls13.TicketKey{key}, *ticketLife
	}
	switch *clientAuth {
	case "":
		if *clientCA != "" {
			return errors.New("-clientca needs -clientauth request or require")
		}
	case "request", "require":
		if *clientCA == "" {
			return errors.New("-clientauth needs -clientca, the CAs to check client certificates against")
		}
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			return err
		}
		ders, err := certs.ParseCertificates(pem)
		if err != nil {
			return err
		}
		for _, der := range ders {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			cfg.ClientRoots = append(cfg.ClientRoots, c)
		}
		cfg.ClientAuth = tls13.RequestClientCert
		if *clientAuth == "require" {
			cfg.ClientAuth = tls13.RequireClientCert
		}
	default:
		return fmt.Errorf("unknown -clientauth %q (want request or require)", *clientAuth)
	}
	if *keylog != "" {
		log, closer, err := keysched.OpenKeyLog(*keylog)
		if err != nil {
			return err
		}
		defer closer.Close()
		cfg.KeyLog = log
		fmt.Fprintf(os.Stderr, "serve: traffic secrets go to %s\n", *keylog)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "serve: TLS 1.3 on %s\n", ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	err = serveTLS(ln, cfg, os.Stdout, *timeout)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func parseSuites(list string) ([]uint16, error) {
	var out []uint16
	for _, name := range strings.Split(list, ",") {
		switch strings.TrimSpace(name) {
		case "aes128":
			out = append(out, tls13.TLSAES128GCMSHA256)
		case "aes256":
			out = append(out, tls13.TLSAES256GCMSHA384)
		case "chacha":
			out = append(out, tls13.TLSCHACHA20POLY1305SHA256)
		default:
			return nil, fmt.Errorf("unknown cipher suite %q (want aes128, aes256 or chacha)", name)
		}
	}
	return out, nil
}

func parseGroups(list string) ([]uint16, error) {
	var out []uint16
	for _, name := range strings.Split(list, ",") {
		switch strings.TrimSpace(name) {
		case "x25519":
			out = append(out, handshake.GroupX25519)
		case "p256":
			out = append(out, handshake.GroupSecp256r1)
		case "x25519mlkem768":
			out = append(out, handshake.GroupX25519MLKEM768)
		case "p256mlkem768":
			out = append(out, handshake.GroupSecp256r1MLKEM768)
		default:
			return nil, fmt.Errorf("unknown group %q (want x25519mlkem768, p256mlkem768, x25519 or p256)", name)
		}
	}
	return out, nil
}

// serveTLS accepts connections, runs each one's handshake and logs how it
// went, and hands the successful ones to an HTTP server. It returns when the
// listener is closed.
func serveTLS(ln net.Listener, cfg *tls13.ServerConfig, log io.Writer, handshakeTimeout time.Duration) error {
	return serveTLSWith(ln, cfg, handler(), log, handshakeTimeout)
}

// serveTLSWith is serveTLS with the handler of the caller's choosing.
func serveTLSWith(ln net.Listener, cfg *tls13.ServerConfig, h http.Handler, log io.Writer, handshakeTimeout time.Duration) error {
	var logMu sync.Mutex
	logf := func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(log, format+"\n", args...)
	}

	ready := &connListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	httpDone := make(chan struct{})
	go func() { defer close(httpDone); srv.Serve(ready) }()

	var wg sync.WaitGroup
	for {
		raw, err := ln.Accept()
		if err != nil {
			wg.Wait()
			srv.Close()
			ready.close()
			<-httpDone
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw.SetDeadline(time.Now().Add(handshakeTimeout))
			c := tls13.Server(raw, cfg)
			if err := c.Handshake(); err != nil {
				logf("%s  handshake failed: %v", raw.RemoteAddr(), err)
				c.Close()
				return
			}
			raw.SetDeadline(time.Time{})
			st := c.ConnectionState()
			who := ""
			if len(st.PeerCertificates) > 0 {
				who = fmt.Sprintf("  client=%q", st.PeerCertificates[0].Subject.CommonName)
			}
			sig := handshake.SignatureSchemeName(st.SignatureScheme)
			if st.Resumed {
				sig = "resumed"
			}
			logf("%s  TLS 1.3  %s  %s  %s  server_name=%q  alpn=%q%s", raw.RemoteAddr(),
				handshake.CipherSuiteName(st.CipherSuite), handshake.GroupName(st.Group), sig, st.ServerName, st.ALPN, who)
			select {
			case ready.conns <- c:
			case <-ready.done:
				c.Close()
			}
		}()
	}
}

// connListener is a listener fed by the accept loop.
type connListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *connListener) close()         { l.once.Do(func() { close(l.done) }) }
func (l *connListener) Close() error   { l.close(); return nil }
func (l *connListener) Addr() net.Addr { return l.addr }

type connKey struct{}

const maxBig = 256 << 20

// handler is the page the server shows: what the connection negotiated, a
// download of any size, and an echo.
func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		c, _ := r.Context().Value(connKey{}).(*tls13.Conn)
		fmt.Fprintf(w, "Hello from Envelope.\n\nThis response crossed a TLS 1.3 connection whose handshake, key schedule\nand record protection are this project's own code.\n\n")
		if c != nil {
			st := c.ConnectionState()
			fmt.Fprintf(w, "cipher suite         %s\n", handshake.CipherSuiteName(st.CipherSuite))
			fmt.Fprintf(w, "key exchange         %s\n", handshake.GroupName(st.Group))
			if st.Resumed {
				fmt.Fprintf(w, "handshake            resumed from a session ticket: no certificate, no signature\n")
			} else {
				fmt.Fprintf(w, "server signature     %s\n", handshake.SignatureSchemeName(st.SignatureScheme))
			}
			fmt.Fprintf(w, "server_name          %q\n", st.ServerName)
			fmt.Fprintf(w, "application protocol %q\n", st.ALPN)
			fmt.Fprintf(w, "client random        %x\n", st.ClientRandom)
			if len(st.PeerCertificates) > 0 {
				fmt.Fprintf(w, "client certificate   %q, issued by %q\n", st.PeerCertificates[0].Subject.CommonName, st.PeerCertificates[0].Issuer.CommonName)
			}
		}
		fmt.Fprintf(w, "\nrequest              %s %s %s\n", r.Method, r.URL.RequestURI(), r.Proto)
		fmt.Fprintf(w, "\nTry /big?n=1000000 for a download of that many bytes, POST to /echo, or /redirect?to=/ .\n")
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if r.URL.Query().Get("n") == "" {
			n, err = 1<<20, nil
		}
		if err != nil || n < 0 || n > maxBig {
			http.Error(w, fmt.Sprintf("n must be 0..%d", maxBig), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		pattern := []byte("0123456789abcdef")
		chunk := make([]byte, 32<<10)
		for i := range chunk {
			chunk[i] = pattern[i%len(pattern)]
		}
		for n > 0 {
			k := min(n, len(chunk))
			if _, err := w.Write(chunk[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	// Only to a path on this server: a demo page that redirects anywhere is an
	// open redirect.
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		to, ok := localPath(r.URL.Query().Get("to"))
		if !ok {
			http.Error(w, "to must be a path on this server, such as /", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, to, http.StatusFound)
	})
	mux.HandleFunc("/hop", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 {
			fmt.Fprintln(w, "arrived")
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/hop?n=%d", n-1), http.StatusFound)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST a body to have it echoed", http.StatusMethodNotAllowed)
			return
		}
		io.Copy(w, http.MaxBytesReader(w, r.Body, maxBig))
	})
	return mux
}

// localPath returns the target of a redirect if it is a path on this server,
// rebuilt from its parsed parts. Browsers drop tabs and newlines inside a URL
// and read a backslash as a slash, so "/\t/host" and "/\\host" would both mean
// "//host" to them; anything with a control character or a backslash is refused
// before it is parsed.
func localPath(to string) (string, bool) {
	for _, r := range to {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "", false
		}
	}
	u, err := url.Parse(to)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil ||
		!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\x00") {
		return "", false
	}
	out := path.Clean(u.EscapedPath())
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, true
}
