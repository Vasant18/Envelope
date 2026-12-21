package certs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSystemRootsReadsAnOverrideFile(t *testing.T) {
	ca, _ := NewCA("Override CA", time.Now())
	other, _ := NewCA("Another CA", time.Now())
	f := filepath.Join(t.TempDir(), "bundle.pem")
	data := append(append([]byte("junk before\n"), EncodeCertificate(ca.DER)...), EncodeCertificate(other.DER)...)
	data = append(data, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")...) // a block that does not parse
	if err := os.WriteFile(f, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", f)
	roots, err := SystemRoots()
	if err != nil || len(roots) != 2 || roots[0].Subject.CommonName != "Override CA" {
		t.Fatalf("%d roots, %v", len(roots), err)
	}
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := SystemRoots(); err == nil {
		t.Error("a missing bundle was accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	os.WriteFile(empty, []byte("nothing here"), 0o644)
	t.Setenv("SSL_CERT_FILE", empty)
	if _, err := SystemRoots(); err == nil {
		t.Error("a bundle with no certificate was accepted")
	}
}

func TestSystemRootsOfThisMachine(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	roots, err := SystemRoots()
	if err != nil {
		t.Skipf("no system roots here: %v", err)
	}
	if len(roots) < 20 {
		t.Errorf("only %d system roots", len(roots))
	}
}
