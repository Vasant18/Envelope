package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssuedCertificatesVerifyAgainstTheCA(t *testing.T) {
	now := time.Now()
	ca, err := NewCA("Test CA", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []KeyKind{ECDSAP256, ECDSAP384, Ed25519, RSA2048} {
		t.Run(string(kind), func(t *testing.T) {
			id, err := ca.IssueServer([]string{"example.test", "127.0.0.1", "::1", "www.example.test"}, kind, now, 24*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := id.Leaf()
			if err != nil {
				t.Fatal(err)
			}
			opts := x509.VerifyOptions{Roots: ca.Pool(), DNSName: "www.example.test", CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			if _, err := leaf.Verify(opts); err != nil {
				t.Fatal(err)
			}
			if len(leaf.IPAddresses) != 2 || len(leaf.DNSNames) != 2 {
				t.Errorf("names: %v %v", leaf.DNSNames, leaf.IPAddresses)
			}
			if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
				t.Error(err)
			}
			if err := leaf.VerifyHostname("other.test"); err == nil {
				t.Error("a name the certificate does not hold was accepted")
			}
			switch kind {
			case ECDSAP256, ECDSAP384:
				if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
					t.Error("not an ECDSA key")
				}
			case Ed25519:
				if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
					t.Error("not an Ed25519 key")
				}
			case RSA2048:
				if k, ok := leaf.PublicKey.(*rsa.PublicKey); !ok || k.N.BitLen() != 2048 {
					t.Error("not a 2048-bit RSA key")
				}
			}
			if !publicKeysEqual(leaf.PublicKey, id.Key.Public()) {
				t.Error("the certificate and key do not match")
			}
		})
	}
}

func TestACertificateIsRefusedOutsideItsValidityOrFromAnotherCA(t *testing.T) {
	now := time.Now()
	ca, _ := NewCA("Test CA", now)
	other, _ := NewCA("Other CA", now)
	id, _ := ca.IssueServer([]string{"example.test"}, ECDSAP256, now, time.Hour)
	leaf, _ := id.Leaf()
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: other.Pool(), CurrentTime: now}); err == nil {
		t.Error("a certificate from another CA verified")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), CurrentTime: now.Add(2 * time.Hour)}); err == nil {
		t.Error("an expired certificate verified")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), CurrentTime: now.Add(-3 * time.Hour)}); err == nil {
		t.Error("a certificate not yet valid verified")
	}
	if _, err := ca.IssueServer(nil, ECDSAP256, now, time.Hour); err == nil {
		t.Error("a certificate with no name was issued")
	}
	if _, err := ca.IssueServer([]string{"x"}, "dsa", now, time.Hour); err == nil {
		t.Error("an unknown key kind was accepted")
	}
}

func TestFilesRoundTripAndKeysAreOwnerOnly(t *testing.T) {
	now := time.Now()
	ca, _ := NewCA("Test CA", now)
	for _, kind := range []KeyKind{ECDSAP256, Ed25519, RSA2048} {
		dir := t.TempDir()
		id, _ := ca.IssueServer([]string{"localhost", "127.0.0.1"}, kind, now, time.Hour)
		if err := WriteFiles(dir, ca, id); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]os.FileMode{"ca.pem": 0o644, "ca.key": 0o600, "server.pem": 0o644, "server.key": 0o600} {
			st, err := os.Stat(filepath.Join(dir, name))
			if err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v", name, st, err)
			}
		}
		loaded, err := LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if len(loaded.Chain) != 1 || !bytes.Equal(loaded.Chain[0], id.Chain[0]) || !publicKeysEqual(loaded.Key.Public(), id.Key.Public()) {
			t.Errorf("%s: the loaded identity differs", kind)
		}
		caChain, err := ParseCertificates(mustRead(t, filepath.Join(dir, "ca.pem")))
		if err != nil || !bytes.Equal(caChain[0], ca.DER) {
			t.Errorf("the CA certificate did not round trip: %v", err)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadIdentityChecksTheKeyBelongsToTheCertificate(t *testing.T) {
	now := time.Now()
	ca, _ := NewCA("Test CA", now)
	a, _ := ca.IssueServer([]string{"a.test"}, ECDSAP256, now, time.Hour)
	b, _ := ca.IssueServer([]string{"b.test"}, ECDSAP256, now, time.Hour)
	dir := t.TempDir()
	if err := WriteFiles(dir, ca, a); err != nil {
		t.Fatal(err)
	}
	keyB, _ := EncodeKey(b.Key)
	os.WriteFile(filepath.Join(dir, "other.key"), keyB, 0o600)
	if _, err := LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "other.key")); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("%v", err)
	}
	if _, err := LoadIdentity(filepath.Join(dir, "missing.pem"), filepath.Join(dir, "server.key")); err == nil {
		t.Error("a missing certificate file was accepted")
	}
	os.WriteFile(filepath.Join(dir, "junk.pem"), []byte("not pem"), 0o644)
	if _, err := LoadIdentity(filepath.Join(dir, "junk.pem"), filepath.Join(dir, "server.key")); err == nil {
		t.Error("junk was accepted as a certificate")
	}
	if _, err := LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "junk.pem")); err == nil {
		t.Error("junk was accepted as a key")
	}
}

func TestParseKeyKind(t *testing.T) {
	for in, want := range map[string]KeyKind{"ecdsa": ECDSAP256, "ecdsa-p256": ECDSAP256, "ecdsa-p384": ECDSAP384, "ed25519": Ed25519, "rsa": RSA2048, "rsa-2048": RSA2048} {
		if got, err := ParseKeyKind(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseKeyKind("dsa"); err == nil {
		t.Error("accepted dsa")
	}
}
