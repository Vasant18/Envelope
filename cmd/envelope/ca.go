package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vasant18/Envelope/certs"
)

// runCA makes a certificate authority and a server certificate it signs, and
// writes them as PEM files for `envelope serve` and for clients to trust.
func runCA(args []string) error {
	fs := flag.NewFlagSet("ca", flag.ContinueOnError)
	dir := fs.String("dir", "envelope-certs", "directory to write ca.pem, ca.key, server.pem and server.key into")
	names := fs.String("names", "localhost,127.0.0.1", "DNS names and IP addresses the server certificate is valid for")
	kind := fs.String("key", "ecdsa-p256", "key of the server certificate: ecdsa-p256, ecdsa-p384, ed25519 or rsa-2048")
	days := fs.Int("days", 90, "days the server certificate is valid")
	force := fs.Bool("force", false, "replace files that exist")
	client := fs.Bool("client", false, "also make client.pem and client.key, a certificate for a client to present (mutual TLS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: envelope ca [-dir d] [-names a,b] [-key kind] [-days n] [-force]")
	}
	if err := makeCA(os.Stdout, *dir, *names, *kind, *days, *force); err != nil {
		return err
	}
	if *client {
		return makeClientCert(os.Stdout, *dir, *kind, *days)
	}
	return nil
}

func makeCA(w io.Writer, dir, names, kind string, days int, force bool) error {
	k, err := certs.ParseKeyKind(kind)
	if err != nil {
		return err
	}
	if days < 1 {
		return errors.New("ca: -days must be at least 1")
	}
	var list []string
	for _, n := range strings.Split(names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			list = append(list, n)
		}
	}
	if !force {
		for _, f := range []string{"ca.pem", "ca.key", "server.pem", "server.key"} {
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				return fmt.Errorf("ca: %s already exists in %s (use -force to replace the files)", f, dir)
			}
		}
	}
	now := time.Now()
	ca, err := certs.NewCA("Envelope test CA", now)
	if err != nil {
		return err
	}
	id, err := ca.IssueServer(list, k, now, time.Duration(days)*24*time.Hour)
	if err != nil {
		return err
	}
	if err := certs.WriteFiles(dir, ca, id); err != nil {
		return err
	}
	sum := sha256.Sum256(ca.DER)
	fmt.Fprintf(w, "wrote ca.pem, ca.key, server.pem and server.key to %s\n", dir)
	fmt.Fprintf(w, "  server certificate  %s key, valid for %s, %d days\n", k, strings.Join(list, ", "), days)
	fmt.Fprintf(w, "  CA fingerprint      sha256 %s\n", hex.EncodeToString(sum[:]))
	fmt.Fprintf(w, "A client trusts the server by trusting ca.pem and nothing else, for example\n")
	fmt.Fprintf(w, "  curl --cacert %s https://localhost:<port>/\n", filepath.Join(dir, "ca.pem"))
	fmt.Fprintf(w, "ca.key is the key to the whole arrangement: keep it out of any other trust store.\n")
	return nil
}

// makeClientCert signs a client certificate with the CA makeCA just wrote.
func makeClientCert(w io.Writer, dir, kind string, days int) error {
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return err
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return err
	}
	ders, err := certs.ParseCertificates(caPEM)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return err
	}
	caKey, err := certs.ParseKey(caKeyPEM)
	if err != nil {
		return err
	}
	k, err := certs.ParseKeyKind(kind)
	if err != nil {
		return err
	}
	id, err := (&certs.CA{Cert: caCert, DER: ders[0], Key: caKey}).IssueClient([]string{"client"}, k, time.Now(), time.Duration(days)*24*time.Hour, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	keyPEM, err := certs.EncodeKey(id.Key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "client.pem"), certs.EncodeCertificate(id.Chain[0]), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "client.key"), keyPEM, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(w, "wrote client.pem and client.key: a client certificate for client authentication, signed by the same CA\n")
	fmt.Fprintf(w, "  envelope serve ... -clientca %s -clientauth require\n", filepath.Join(dir, "ca.pem"))
	return nil
}
