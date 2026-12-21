package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/tls13"
)

func startTicketServer(t *testing.T, tickets bool) (url, rootsFile string, log *safeBuffer) {
	t.Helper()
	ca, err := certs.NewCA("test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id, err := ca.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls13.ServerConfig{Identity: id, ALPN: []string{"http/1.1"}}
	if tickets {
		key, err := tls13.NewTicketKey()
		if err != nil {
			t.Fatal(err)
		}
		cfg.SessionTickets, cfg.TicketKeys = true, []tls13.TicketKey{key}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log = &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveTLS(ln, cfg, log, 3*time.Second) }()
	t.Cleanup(func() { ln.Close(); <-done })
	rootsFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(rootsFile, certs.EncodeCertificate(ca.DER), 0o644); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "https://localhost:" + port + "/", rootsFile, log
}

func TestResumeShowsWhatResumingSaves(t *testing.T) {
	url, roots, log := startTicketServer(t, true)
	var out bytes.Buffer
	if err := doResume(&out, url, 4, getOptions{roots: roots, timeout: 10 * time.Second}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got := out.String()
	var full, resumed int
	for _, line := range strings.Split(got, "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] >= "1" && f[0] <= "9" && f[1] == "full" {
			full++
		}
		if len(f) > 1 && f[0] >= "1" && f[0] <= "9" && f[1] == "resumed" {
			resumed++
		}
	}
	if full != 1 || resumed != 3 || !strings.Contains(got, "fewer bytes from the server") {
		t.Errorf("the table:\n%s", got)
	}
	if n := strings.Count(log.String(), "resumed"); n != 3 {
		t.Errorf("the server logged %d resumed connections:\n%s", n, log.String())
	}
}

func TestResumeWithAServerThatSendsNoTickets(t *testing.T) {
	url, roots, _ := startTicketServer(t, false)
	var out bytes.Buffer
	if err := doResume(&out, url, 3, getOptions{roots: roots, timeout: 10 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\nfull") != 0 || strings.Count(out.String(), "  full  ") != 3 || !strings.Contains(out.String(), "no connection resumed") {
		t.Errorf("the table:\n%s", out.String())
	}
}

func TestResumeUsage(t *testing.T) {
	if err := runResume([]string{"-n", "1", "https://localhost/"}); err == nil {
		t.Error("one connection cannot show a resumption")
	}
	if err := runResume(nil); err == nil {
		t.Error("no URL was accepted")
	}
}

// Opt in with ENVELOPE_NETWORK=1: real sites that hand out tickets resume with
// this client.
func TestResumeWithRealSites(t *testing.T) {
	if os.Getenv("ENVELOPE_NETWORK") == "" {
		t.Skip("set ENVELOPE_NETWORK=1 to fetch real sites")
	}
	for _, site := range []string{"https://www.cloudflare.com/", "https://www.google.com/", "https://en.wikipedia.org/"} {
		t.Run(site, func(t *testing.T) {
			var out bytes.Buffer
			if err := doResume(&out, site, 3, getOptions{timeout: 20 * time.Second}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "fewer bytes from the server") {
				t.Errorf("%s did not resume:\n%s", site, out.String())
			}
		})
	}
}
