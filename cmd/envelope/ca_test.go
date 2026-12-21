package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
)

func TestCAWritesFilesAFreshClientCanTrust(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	var out bytes.Buffer
	if err := makeCA(&out, dir, "localhost, 127.0.0.1 ,example.test", "ed25519", 30, false); err != nil {
		t.Fatal(err)
	}
	id, err := certs.LoadIdentity(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := certs.ParseCertificates(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER[0])
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf, _ := id.Leaf()
	for _, name := range []string{"localhost", "127.0.0.1", "example.test"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := leaf.NotAfter.Sub(time.Now()); got < 29*24*time.Hour || got > 31*24*time.Hour {
		t.Errorf("valid for %v, asked for 30 days", got)
	}
	sum := sha256.Sum256(caDER[0])
	if !strings.Contains(out.String(), hex.EncodeToString(sum[:])) || !strings.Contains(out.String(), "ed25519") {
		t.Errorf("output:\n%s", out.String())
	}
	if st, _ := os.Stat(filepath.Join(dir, "ca.key")); st.Mode().Perm() != 0o600 {
		t.Errorf("ca.key is %v", st.Mode().Perm())
	}
}

func TestCARefusesToReplaceFilesUnlessForced(t *testing.T) {
	dir := t.TempDir()
	if err := makeCA(&bytes.Buffer{}, dir, "localhost", "ecdsa", 1, false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "server.key"))
	err := makeCA(&bytes.Buffer{}, dir, "localhost", "ecdsa", 1, false)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("%v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "server.key")); !bytes.Equal(before, after) {
		t.Error("a refused run changed the key")
	}
	if err := makeCA(&bytes.Buffer{}, dir, "localhost", "ecdsa", 1, true); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "server.key")); bytes.Equal(before, after) {
		t.Error("-force did not replace the key")
	}
}

func TestCARejectsBadArguments(t *testing.T) {
	for name, args := range map[string][]any{
		"unknown key": {"localhost", "dsa", 1},
		"no days":     {"localhost", "ecdsa", 0},
		"no names":    {" , ", "ecdsa", 1},
	} {
		if err := makeCA(&bytes.Buffer{}, t.TempDir(), args[0].(string), args[1].(string), args[2].(int), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := runCA([]string{"extra"}); err == nil {
		t.Error("a stray argument was accepted")
	}
}
