package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/tls13"
)

// runProxy terminates TLS in front of a backend: clients speak TLS 1.3 to this
// process, which reads their requests in the clear, can look at them, and
// forwards them to the backend over plain HTTP or over a second TLS connection.
func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:17708", "address to listen on")
	certFile := fs.String("cert", "", "server certificate chain, PEM (from envelope ca)")
	keyFile := fs.String("key", "", "server private key, PEM")
	backend := fs.String("backend", "", "where requests go: http://host:port (in the clear) or https://host:port (encrypted again)")
	roots := fs.String("roots", "", "PEM file of the CAs the backend's certificate is checked against (https backend; default: the system's roots)")
	insecure := fs.Bool("k", false, "do not check the backend's certificate (https backend)")
	inspect := fs.Bool("inspect", false, "print every request as the proxy sees it after decryption")
	waf := fs.Bool("waf", false, "refuse requests that match a few attack signatures, which only works because TLS ended here")
	maxBody := fs.Int64("maxbody", 1<<20, "largest request body, in bytes")
	timeout := fs.Duration("timeout", 10*time.Second, "how long a client may take to finish the handshake")
	clientCA := fs.String("clientca", "", "PEM file of the CAs client certificates are checked against")
	clientAuth := fs.String("clientauth", "", "ask clients for a certificate: request or require (needs -clientca)")
	tickets := fs.Bool("tickets", true, "give clients session tickets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *certFile == "" || *keyFile == "" || *backend == "" {
		return errors.New("usage: envelope proxy -cert server.pem -key server.key -backend http://127.0.0.1:17709 [-listen addr] [-inspect] [-waf]")
	}
	id, err := certs.LoadIdentity(*certFile, *keyFile)
	if err != nil {
		return err
	}
	cfg := &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}}
	if *tickets {
		key, err := tls13.NewTicketKey()
		if err != nil {
			return err
		}
		cfg.SessionTickets, cfg.TicketKeys = true, []tls13.TicketKey{key}
	}
	switch *clientAuth {
	case "":
		if *clientCA != "" {
			return errors.New("-clientca needs -clientauth request or require")
		}
	case "request", "require":
		if *clientCA == "" {
			return errors.New("-clientauth needs -clientca")
		}
		if cfg.ClientRoots, err = loadRoots(*clientCA); err != nil {
			return err
		}
		cfg.ClientAuth = tls13.RequestClientCert
		if *clientAuth == "require" {
			cfg.ClientAuth = tls13.RequireClientCert
		}
	default:
		return fmt.Errorf("unknown -clientauth %q (want request or require)", *clientAuth)
	}

	opts := proxyOptions{waf: *waf, maxBody: *maxBody, log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, "proxy: "+f+"\n", a...) }}
	if opts.backend, err = url.Parse(*backend); err != nil || opts.backend.Host == "" {
		return fmt.Errorf("-backend %q is not a URL", *backend)
	}
	if *inspect {
		opts.inspect = os.Stdout
	}
	var base tls13.ClientConfig
	if opts.backend.Scheme == "https" {
		base = tls13.ClientConfig{ALPN: []string{"http/1.1"}, InsecureSkipVerify: *insecure}
		if !*insecure {
			if base.Roots, err = loadRoots(*roots); err != nil {
				return fmt.Errorf("no roots to trust for the backend: %w (use -roots, or -k to skip the check)", err)
			}
		}
	}
	opts.transport = backendTransport(opts.backend, base)
	h, err := newProxyHandler(opts)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "proxy: TLS 1.3 on %s -> %s\n", ln.Addr(), opts.backend)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	err = serveTLSWith(ln, cfg, h, os.Stderr, *timeout)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// backendTransport connects to the backend: plain TCP for http, this
// project's own TLS client for https.
func backendTransport(backend *url.URL, base tls13.ClientConfig) *http.Transport {
	t := &http.Transport{
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	if backend.Scheme == "https" {
		t.DialTLSContext = ourTLSDialer(base, nil)
	}
	return t
}

type proxyOptions struct {
	backend   *url.URL
	transport http.RoundTripper
	waf       bool
	inspect   io.Writer // the decrypted requests, as the proxy sees them
	maxBody   int64
	log       func(format string, args ...any)
}

type proxy struct {
	opts proxyOptions
	rp   *httputil.ReverseProxy
	mu   sync.Mutex // one inspect dump at a time
}

// Headers this proxy sets from what it knows, and so removes from what a
// client sends: otherwise a client could say who it is. Names are compared after
// lower-casing and turning "_" into "-", since a backend that maps headers to
// environment variables (CGI, WSGI, PHP) cannot tell X_Client_Cert_Subject from
// X-Client-Cert-Subject, and would take the client's for the proxy's.
var (
	vouchedHeaders  = []string{"forwarded", "x-real-ip"}
	vouchedPrefixes = []string{"x-forwarded-", "x-envelope-", "x-client-cert-"}
)

func vouched(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	for _, v := range vouchedHeaders {
		if n == v {
			return true
		}
	}
	for _, p := range vouchedPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func newProxyHandler(o proxyOptions) (http.Handler, error) {
	if o.backend == nil || (o.backend.Scheme != "http" && o.backend.Scheme != "https") {
		return nil, errors.New("proxy: the backend is an http:// or https:// URL")
	}
	if o.maxBody <= 0 {
		o.maxBody = 1 << 20
	}
	if o.log == nil {
		o.log = func(string, ...any) {}
	}
	p := &proxy{opts: o}
	p.rp = &httputil.ReverseProxy{
		Transport: o.transport,
		Rewrite:   p.rewrite,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			o.log("%s %s: the backend failed: %v", r.Method, r.URL.Path, err)
			http.Error(w, "bad gateway\n", http.StatusBadGateway)
		},
	}
	return p, nil
}

// rewrite builds the request the backend gets. ReverseProxy has already taken
// out the hop-by-hop headers and the client's own Forwarded and X-Forwarded-*.
func (p *proxy) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(p.opts.backend)
	pr.Out.Host = pr.In.Host
	for k := range pr.Out.Header {
		if vouched(k) {
			delete(pr.Out.Header, k)
		}
	}
	// Trailers follow the body and a backend may merge them into the headers, so
	// a client's are not passed on: they could carry any of the headers above.
	pr.Out.Trailer = nil
	pr.Out.Header.Del("Trailer")
	if host, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
		pr.Out.Header.Set("X-Forwarded-For", host)
	}
	pr.Out.Header.Set("X-Forwarded-Proto", "https")
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)

	if c, ok := pr.In.Context().Value(connKey{}).(*tls13.Conn); ok {
		st := c.ConnectionState()
		how := "full"
		if st.Resumed {
			how = "resumed"
		}
		pr.Out.Header.Set("X-Envelope-Tls", fmt.Sprintf("TLSv1.3 %s %s %s", bareName(handshake.CipherSuiteName(st.CipherSuite)), bareName(handshake.GroupName(st.Group)), how))
		if st.ServerName != "" {
			pr.Out.Header.Set("X-Envelope-Sni", encodeHeader(st.ServerName))
		}
		// Only certificates the server verified: the handshake refused any other.
		// The whole distinguished name and a fingerprint, not a name picked out
		// of it, so two certificates are never reported alike.
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			sum := sha256.Sum256(leaf.Raw)
			pr.Out.Header.Set("X-Client-Cert-Subject", encodeHeader(leaf.Subject.String()))
			pr.Out.Header.Set("X-Client-Cert-Issuer", encodeHeader(leaf.Issuer.String()))
			pr.Out.Header.Set("X-Client-Cert-Sha256", hex.EncodeToString(sum[:]))
		}
	}
}

// encodeHeader makes a value from a certificate or a hello safe to put in a
// header without changing what it says: printable ASCII stays, and everything
// else (and "%") becomes %XX, so a backend can decode it and two different values
// never come out the same.
func encodeHeader(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f && c != '%' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		limited := http.MaxBytesReader(w, r.Body, p.opts.maxBody)
		if p.opts.waf || p.opts.inspect != nil {
			var err error
			if body, err = io.ReadAll(limited); err != nil {
				http.Error(w, "request body too large\n", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		} else {
			r.Body = limited
		}
	}
	if p.opts.inspect != nil {
		p.dump(r, body)
	}
	if p.opts.waf {
		if rule, where := wafCheck(r, body); rule != "" {
			p.opts.log("%s %s refused: %s in the %s", r.Method, r.URL.Path, rule, where)
			http.Error(w, "refused: "+rule+"\n", http.StatusForbidden)
			return
		}
	}
	p.rp.ServeHTTP(w, r)
}

// dump prints a request the way the proxy sees it once TLS is gone: this is
// what a WAF, a cache or a logger on this side can read, and what a network
// observer cannot.
func (p *proxy) dump(r *http.Request, body []byte) {
	var b strings.Builder
	fmt.Fprintf(&b, "[proxy] %s  %s %s %s\n", r.RemoteAddr, r.Method, r.URL.RequestURI(), r.Proto)
	fmt.Fprintf(&b, "  Host: %s\n", r.Host)
	for k, vs := range r.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "  %s: %s\n", k, v)
		}
	}
	if len(body) > 0 {
		shown := body
		more := ""
		if len(shown) > 300 {
			shown, more = shown[:300], fmt.Sprintf(" ... (%d bytes in all)", len(body))
		}
		fmt.Fprintf(&b, "  body: %q%s\n", shown, more)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	io.WriteString(p.opts.inspect, b.String())
}

type wafRule struct {
	name string
	re   *regexp.Regexp
}

// A few signatures of the kind a web application firewall starts from. They are
// there to show what is possible once the plaintext is in hand, not to defend
// anything.
var wafRules = []wafRule{
	{"path traversal", regexp.MustCompile(`(?:^|[/\\])\.\.(?:[/\\]|$)`)},
	{"SQL injection", regexp.MustCompile(`(?i)['"]\s*(?:or|and)\s+\S+\s*=|\bunion\s+(?:all\s+)?select\b|;\s*drop\s+table\b`)},
	{"script injection", regexp.MustCompile(`(?i)<\s*script\b|javascript:|\bonerror\s*=`)},
	{"shell function injection", regexp.MustCompile(`\(\)\s*\{`)},
	{"JNDI lookup", regexp.MustCompile(`(?i)\$\{\s*jndi:`)},
}

// wafCheck looks at the path, the query, every header value and the body,
// each after decoding (up to three times, for requests encoded twice).
func wafCheck(r *http.Request, body []byte) (rule, where string) {
	check := func(place, text string) (string, string) {
		for i := 0; i < 3; i++ {
			for _, wr := range wafRules {
				if wr.re.MatchString(text) {
					return wr.name, place
				}
			}
			next, err := url.QueryUnescape(text)
			if err != nil || next == text {
				break
			}
			text = next
		}
		return "", ""
	}
	if rule, where = check("path", r.URL.Path); rule != "" {
		return
	}
	if rule, where = check("query", r.URL.RawQuery); rule != "" {
		return
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			if rule, where = check("header "+k, v); rule != "" {
				return
			}
		}
	}
	if len(body) > 0 {
		return check("body", string(body))
	}
	return "", ""
}
