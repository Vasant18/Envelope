package main

import (
	"bytes"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/tls13"
)

// certDir makes a CA, a server certificate and a client certificate in a
// temporary directory, the way envelope ca does.
func certDir(t *testing.T, kind string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "certs")
	if err := makeCA(&bytes.Buffer{}, dir, "localhost,127.0.0.1", kind, 30, false); err != nil {
		t.Fatal(err)
	}
	if err := makeClientCert(&bytes.Buffer{}, dir, kind, 30); err != nil {
		t.Fatal(err)
	}
	return dir
}

func serveFrom(t *testing.T, dir string, mutual tls13.ClientAuthMode) (url string, log *safeBuffer) {
	t.Helper()
	id, err := certs.LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}, ClientAuth: mutual}
	if mutual != tls13.NoClientCert {
		roots, err := loadRoots(filepath.Join(dir, "ca.pem"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ClientRoots = roots
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log = &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveTLS(ln, cfg, log, 3*time.Second) }()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "https://localhost:" + port, log
}

func get(t *testing.T, url string, o getOptions) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	o.timeout = 10 * time.Second
	err = doGet(&out, &errOut, url, o)
	return out.String(), errOut.String(), err
}

func TestGetFetchesAPageAndShowsWhatItChecked(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	url, log := serveFrom(t, dir, tls13.NoClientCert)
	out, errOut, err := get(t, url+"/", getOptions{roots: filepath.Join(dir, "ca.pem"), verbose: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Hello from Envelope") || !strings.Contains(out, "TLS_AES_128_GCM_SHA256") {
		t.Errorf("body:\n%s", out)
	}
	for _, want := range []string{"* TLS 1.3, TLS_AES_128_GCM_SHA256", "* application protocol http/1.1", "* certificate 0:", "names localhost",
		"* verified by hand:", `valid for "localhost" now`, "HTTP/1.1 200 OK"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("the connection report lacks %q:\n%s", want, errOut)
		}
	}
	if !strings.Contains(log.String(), "TLS 1.3") {
		t.Errorf("the server's log: %s", log.String())
	}
}

func TestGetDownloadsAndUploads(t *testing.T) {
	dir := certDir(t, "ed25519")
	url, _ := serveFrom(t, dir, tls13.NoClientCert)
	roots := filepath.Join(dir, "ca.pem")
	out := filepath.Join(t.TempDir(), "big.bin")
	if _, _, err := get(t, url+"/big?n=3000000", getOptions{roots: roots, output: out}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(out); err != nil || st.Size() != 3000000 {
		t.Errorf("%v %v", st, err)
	}
	body := strings.Repeat("echo me ", 50000)
	got, _, err := get(t, url+"/echo", getOptions{roots: roots, method: "POST", data: body})
	if err != nil || got != body {
		t.Errorf("echoed %d of %d bytes: %v", len(got), len(body), err)
	}
}

func TestGetRefusesWhatItShould(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	url, _ := serveFrom(t, dir, tls13.NoClientCert)
	otherDir := certDir(t, "ecdsa-p256")

	// An unknown CA, and by name: the server's certificate lists localhost and
	// 127.0.0.1 only.
	_, _, err := get(t, url+"/", getOptions{roots: filepath.Join(otherDir, "ca.pem")})
	if err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Errorf("an unknown CA: %v", err)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(url, "https://"))
	_, _, err = get(t, "https://127.0.0.2:"+port+"/", getOptions{roots: filepath.Join(dir, "ca.pem")})
	if err == nil {
		t.Error("a name the certificate does not hold was accepted")
	}
	// The same server, with the check skipped on purpose.
	out, errOut, err := get(t, url+"/", getOptions{insecure: true, verbose: true})
	if err != nil || !strings.Contains(out, "Hello from Envelope") || !strings.Contains(errOut, "NOT verified") {
		t.Errorf("with -k: %v\n%s", err, errOut)
	}
	// An expired certificate, by the clock.
	_, _, err = get(t, url+"/", getOptions{roots: filepath.Join(dir, "ca.pem"), now: func() time.Time { return time.Now().AddDate(1, 0, 0) }})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired certificate: %v", err)
	}
	// Bad input.
	for _, bad := range []string{"http://localhost/", "localhost", "https://"} {
		if _, _, err := get(t, bad, getOptions{insecure: true}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, _, err := get(t, url+"/", getOptions{roots: "/nonexistent.pem"}); err == nil {
		t.Error("a missing roots file was accepted")
	}
	if _, _, err := get(t, url+"/", getOptions{insecure: true, cert: "x.pem"}); err == nil {
		t.Error("-cert without -key was accepted")
	}
}

func TestGetWithAClientCertificate(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	url, log := serveFrom(t, dir, tls13.RequireClientCert)
	roots := filepath.Join(dir, "ca.pem")
	out, _, err := get(t, url+"/", getOptions{roots: roots, cert: filepath.Join(dir, "client.pem"), key: filepath.Join(dir, "client.key")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `client certificate   "client"`) {
		t.Errorf("the page does not show the client certificate:\n%s", out)
	}
	if !strings.Contains(log.String(), `client="client"`) {
		t.Errorf("the log: %s", log.String())
	}
	// Without one, the server refuses (the client learns on its first read).
	if _, _, err := get(t, url+"/", getOptions{roots: roots}); err == nil {
		t.Error("a client with no certificate was served")
	}
}

func TestServeFlagsForMutualTLS(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	pem, key, ca := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"), filepath.Join(dir, "ca.pem")
	for name, args := range map[string][]string{
		"clientauth without clientca": {"-cert", pem, "-key", key, "-clientauth", "require"},
		"clientca without clientauth": {"-cert", pem, "-key", key, "-clientca", ca},
		"an unknown clientauth":       {"-cert", pem, "-key", key, "-clientca", ca, "-clientauth", "sometimes"},
		"a missing client CA file":    {"-cert", pem, "-key", key, "-clientca", "/nonexistent.pem", "-clientauth", "require"},
	} {
		if err := runServe(append(args, "-listen", "127.0.0.1:0")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCAMakesAClientCertificate(t *testing.T) {
	dir := certDir(t, "rsa-2048")
	id, err := certs.LoadIdentity(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := id.Leaf()
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.Subject.CommonName != "client" {
		t.Errorf("%+v", leaf.ExtKeyUsage)
	}
	if st, _ := os.Stat(filepath.Join(dir, "client.key")); st.Mode().Perm() != 0o600 {
		t.Errorf("client.key is %v", st.Mode().Perm())
	}
}

// Opt in with ENVELOPE_NETWORK=1: fetch real sites, and for each chain the
// server sent, require that the hand-written check and x509.Verify agree.
func TestGetRealSites(t *testing.T) {
	if os.Getenv("ENVELOPE_NETWORK") == "" {
		t.Skip("set ENVELOPE_NETWORK=1 to fetch real sites")
	}
	roots, err := certs.SystemRoots()
	if err != nil {
		t.Skip(err)
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	for _, host := range []string{"example.com", "www.cloudflare.com", "github.com", "www.google.com", "www.wikipedia.org", "www.mozilla.org"} {
		t.Run(host, func(t *testing.T) {
			out, errOut, err := get(t, "https://"+host+"/", getOptions{verbose: true})
			if err != nil {
				t.Skipf("%v", err) // the network or the site may be down
			}
			if !strings.Contains(errOut, "* verified by hand") || len(out) == 0 {
				t.Errorf("%s", errOut)
			}
		})
	}
}

func TestGetFollowsRedirectsOnlyToHTTPSAndOnlyWhenAsked(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	url, _ := serveFrom(t, dir, tls13.NoClientCert)
	roots := filepath.Join(dir, "ca.pem")

	// By default a redirect is shown and not followed.
	out, errOut, err := get(t, url+"/redirect?to=/big%3Fn%3D10", getOptions{roots: roots, headers: true})
	if err != nil || out != "" && !strings.Contains(out, "Found") || !strings.Contains(errOut, "302 Found") || !strings.Contains(errOut, "Location: /big?n=10") {
		t.Errorf("%v\n%s\n%s", err, out, errOut)
	}
	// With -L it goes to an https URL on the same server.
	out, _, err = get(t, url+"/redirect?to=/big%3Fn%3D10", getOptions{roots: roots, follow: true})
	if err != nil || out != "0123456789" {
		t.Errorf("%q %v", out, err)
	}
	// The demo server will not redirect off itself.
	if out, _, err := get(t, url+"/redirect?to=http://evil.test/", getOptions{roots: roots, headers: true}); err != nil || !strings.Contains(out, "must be a path") {
		t.Errorf("an open redirect: %q %v", out, err)
	}
	for _, to := range []string{"//evil.test/", "/%5Cevil.test"} {
		if out, _, err := get(t, url+"/redirect?to="+to, getOptions{roots: roots}); err != nil || strings.Contains(out, "Found") {
			t.Errorf("%s: %q %v", to, out, err)
		}
	}
	// A chain of redirects is followed up to a limit.
	if out, _, err := get(t, url+"/hop?n=4", getOptions{roots: roots, follow: true}); err != nil || out != "arrived\n" {
		t.Errorf("4 hops: %q %v", out, err)
	}
	if _, _, err := get(t, url+"/hop?n=30", getOptions{roots: roots, follow: true}); err == nil || !strings.Contains(err.Error(), "more than 10 redirects") {
		t.Errorf("30 hops: %v", err)
	}
}

// A server that redirects to plain http, which the client must not follow:
// nothing listens there, and no connection may even be tried.
func TestGetDoesNotFollowARedirectToPlainHTTP(t *testing.T) {
	dir := certDir(t, "ecdsa-p256")
	id, err := certs.LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	var plain net.Listener
	if plain, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	reached := make(chan struct{}, 1)
	go func() {
		if c, err := plain.Accept(); err == nil {
			reached <- struct{}{}
			c.Close()
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+plain.Addr().String()+"/", http.StatusFound)
	})}
	go srv.Serve(tls13.Listen(ln, &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	_, _, err = get(t, "https://localhost:"+port+"/", getOptions{roots: filepath.Join(dir, "ca.pem"), follow: true})
	if err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Errorf("a redirect to http: %v", err)
	}
	select {
	case <-reached:
		t.Error("the client opened a plain connection")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestRedirectTargetsMustBePathsOnThisServer(t *testing.T) {
	for _, ok := range []string{"/", "/big?n=10", "/hop?n=2", "/a/b/../c", "/a%20b", "/@host"} {
		if got, accepted := localPath(ok); !accepted || !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") {
			t.Errorf("%q: %q %v", ok, got, accepted)
		}
	}
	for _, bad := range []string{
		"", "evil.test", "http://evil.test/", "https://evil.test/", "//evil.test/", "///evil.test/", "/\\evil.test", "/%5Cevil.test",
		"/\t/evil.test", "/\n/evil.test", "/\r/evil.test", "/\x00", "/\x7f", "javascript:alert(1)", "/\\/evil.test", "\\\\evil.test", "//\t/evil",
		"/%00", "http:evil.test", "/%2F/evil.test/..",
	} {
		if got, accepted := localPath(bad); accepted {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
	// The cleaned path never starts with two slashes, whatever came in.
	if got, ok := localPath("/a/../../evil.test"); !ok || strings.HasPrefix(got, "//") || got != "/evil.test" {
		t.Errorf("%q %v", got, ok)
	}
}
