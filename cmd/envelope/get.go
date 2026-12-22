package main

import (
	"bytes"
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
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/tls13"
)

// runGet fetches an https URL with this project's TLS client: the handshake,
// the certificate checks and every record are its own code, and net/http only
// writes the request and reads the response on top of the connection.
func runGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	var o getOptions
	fs.StringVar(&o.roots, "roots", "", "PEM file of the CAs to trust (default: the system's roots, or $SSL_CERT_FILE)")
	fs.BoolVar(&o.insecure, "k", false, "do not check the certificate chain or name (the server still signs the handshake)")
	fs.StringVar(&o.cert, "cert", "", "client certificate chain, PEM, for mutual TLS")
	fs.StringVar(&o.key, "key", "", "client private key, PEM")
	fs.BoolVar(&o.verbose, "v", false, "show the connection: suite, key exchange, certificate chain and what was checked")
	fs.BoolVar(&o.headers, "i", false, "print the response status and headers before the body")
	fs.StringVar(&o.method, "X", "GET", "request method")
	fs.StringVar(&o.data, "d", "", "request body")
	fs.StringVar(&o.output, "o", "", "write the body to this file instead of standard output")
	fs.BoolVar(&o.follow, "L", false, "follow redirects, to https URLs only (up to 10)")
	fs.DurationVar(&o.timeout, "timeout", 20*time.Second, "give up after this long")
	keylog := fs.String("keylog", os.Getenv("SSLKEYLOGFILE"), "append the traffic secrets to this file, in the format Wireshark reads (default: $SSLKEYLOGFILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: envelope get [-v] [-i] [-k] [-roots ca.pem] [-cert c.pem -key k.pem] [-X method] [-d body] https://host/path")
	}
	if *keylog != "" {
		log, closer, err := keysched.OpenKeyLog(*keylog)
		if err != nil {
			return err
		}
		defer closer.Close()
		o.keylog = log
	}
	return doGet(os.Stdout, os.Stderr, fs.Arg(0), o)
}

type getOptions struct {
	roots, cert, key, method, data, output string
	insecure, verbose, headers, follow     bool
	timeout                                time.Duration
	keylog                                 *keysched.KeyLog
	now                                    func() time.Time
	cache                                  tls13.SessionCache          // tickets kept between fetches
	onConn                                 func(tls13.ConnectionState) // told of each connection made
}

func loadRoots(file string) ([]*x509.Certificate, error) {
	if file == "" {
		return certs.SystemRoots()
	}
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	ders, err := certs.ParseCertificates(pem)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func doGet(stdout, stderr io.Writer, rawURL string, o getOptions) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("get: %q is not a URL", rawURL)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("get: only https URLs, not %q", u.Scheme)
	}
	base := tls13.ClientConfig{ALPN: []string{"http/1.1"}, InsecureSkipVerify: o.insecure, KeyLog: o.keylog, Now: o.now, SessionCache: o.cache}
	if !o.insecure {
		roots, err := loadRoots(o.roots)
		if err != nil {
			return fmt.Errorf("get: no roots to trust: %w (use -roots, or -k to skip the check)", err)
		}
		base.Roots = roots
	}
	if (o.cert == "") != (o.key == "") {
		return errors.New("get: -cert and -key go together")
	}
	if o.cert != "" {
		if base.Identity, err = certs.LoadIdentity(o.cert, o.key); err != nil {
			return err
		}
	}

	var mu sync.Mutex
	var seen []tls13.ConnectionState
	transport := &http.Transport{
		DialTLSContext: ourTLSDialer(base, func(st tls13.ConnectionState) {
			mu.Lock()
			seen = append(seen, st)
			mu.Unlock()
			if o.onConn != nil {
				o.onConn(st)
			}
		}),
		// The only connections this client makes are TLS ones: a plain
		// connection, which a redirect to http:// would need, is refused.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("get: plain-text connections are refused")
		},
		ForceAttemptHTTP2: false,
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	var body io.Reader
	if o.data != "" {
		body = strings.NewReader(o.data)
	}
	req, err := http.NewRequestWithContext(ctx, o.method, rawURL, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "envelope/1")
	client := &http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		switch {
		case !o.follow:
			return http.ErrUseLastResponse
		case next.URL.Scheme != "https":
			return fmt.Errorf("get: refusing to follow a redirect to %s://, which is not encrypted", next.URL.Scheme)
		case len(via) >= 10:
			return errors.New("get: more than 10 redirects")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if o.verbose {
		mu.Lock()
		for _, st := range seen {
			describeConnection(stderr, st, base.InsecureSkipVerify)
		}
		mu.Unlock()
	}
	if o.headers || o.verbose {
		fmt.Fprintf(stderr, "%s %s\n", resp.Proto, resp.Status)
		for k, vs := range resp.Header {
			for _, v := range vs {
				fmt.Fprintf(stderr, "%s: %s\n", k, v)
			}
		}
		fmt.Fprintln(stderr)
	}
	out := stdout
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		return err
	}
	return nil
}

// ourTLSDialer dials with this project's TLS client: the server name is the
// host of the address, and onConn is told of each connection made.
func ourTLSDialer(base tls13.ClientConfig, onConn func(tls13.ConnectionState)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		raw, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := base
		cfg.ServerName = host
		c := tls13.ClientConn(raw, &cfg)
		if dl, ok := ctx.Deadline(); ok {
			raw.SetDeadline(dl)
		}
		if err := c.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		raw.SetDeadline(time.Time{})
		if onConn != nil {
			onConn(c.ConnectionState())
		}
		return c, nil
	}
}

func describeConnection(w io.Writer, st tls13.ConnectionState, unverified bool) {
	if st.Resumed {
		fmt.Fprintf(w, "* TLS 1.3, %s, key exchange %s, resumed from a session ticket: no certificate was sent, so these are the ones of the session it continues\n", handshake.CipherSuiteName(st.CipherSuite), handshake.GroupName(st.Group))
	} else {
		fmt.Fprintf(w, "* TLS 1.3, %s, key exchange %s, server signature %s\n", handshake.CipherSuiteName(st.CipherSuite), handshake.GroupName(st.Group), handshake.SignatureSchemeName(st.SignatureScheme))
	}
	if st.ALPN != "" {
		fmt.Fprintf(w, "* application protocol %s\n", st.ALPN)
	}
	for i, c := range st.PeerCertificates {
		fmt.Fprintf(w, "* certificate %d: %s\n", i, certLine(c))
	}
	switch {
	case unverified:
		fmt.Fprintf(w, "* the chain was NOT verified (-k): the server proved it holds the key of that certificate, which says nothing about whose it is\n")
	case len(st.VerifiedChain) > 0:
		var names []string
		for _, c := range st.VerifiedChain {
			names = append(names, fmt.Sprintf("%q", nameOf(c)))
		}
		fmt.Fprintf(w, "* verified by hand: %s, valid for %q now, usable for server authentication\n", strings.Join(names, " -> "), st.ServerName)
	}
}

func nameOf(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.Subject.Organization) > 0 {
		return c.Subject.Organization[0]
	}
	return c.Subject.String()
}

func certLine(c *x509.Certificate) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%q, issued by %q, %s key, signed with %s, valid %s to %s", nameOf(c), c.Issuer.CommonName, c.PublicKeyAlgorithm,
		c.SignatureAlgorithm, c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"))
	if len(c.DNSNames) > 0 {
		names := c.DNSNames
		more := ""
		if len(names) > 4 {
			names, more = names[:4], fmt.Sprintf(" and %d more", len(c.DNSNames)-4)
		}
		fmt.Fprintf(&b, ", names %s%s", strings.Join(names, ", "), more)
	}
	return b.String()
}
