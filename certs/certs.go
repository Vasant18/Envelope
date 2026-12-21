// Package certs makes the certificates the server tests and the command line
// need: a certificate authority, server certificates it signs, and the PEM
// files they are kept in. It builds them with crypto/x509; checking a chain
// is done elsewhere.
package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// KeyKind is the kind of key a certificate holds.
type KeyKind string

const (
	ECDSAP256 KeyKind = "ecdsa-p256"
	ECDSAP384 KeyKind = "ecdsa-p384"
	Ed25519   KeyKind = "ed25519"
	RSA2048   KeyKind = "rsa-2048"
)

// ParseKeyKind reads the names the command line uses.
func ParseKeyKind(s string) (KeyKind, error) {
	switch k := KeyKind(s); k {
	case ECDSAP256, ECDSAP384, Ed25519, RSA2048:
		return k, nil
	case "ecdsa":
		return ECDSAP256, nil
	case "rsa":
		return RSA2048, nil
	}
	return "", fmt.Errorf("certs: unknown key kind %q (want ecdsa-p256, ecdsa-p384, ed25519 or rsa-2048)", s)
}

// GenerateKey makes a key of the kind.
func GenerateKey(kind KeyKind) (crypto.Signer, error) {
	switch kind {
	case ECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case Ed25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return nil, fmt.Errorf("certs: unknown key kind %q", kind)
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// CA is a certificate authority: a self-signed certificate and its key.
type CA struct {
	Cert *x509.Certificate
	DER  []byte
	Key  crypto.Signer
}

// NewCA makes a CA that is valid from an hour before now for ten years.
func NewCA(commonName string, now time.Time) (*CA, error) {
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Envelope test CA"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, DER: der, Key: key}, nil
}

// Pool is a certificate pool holding only this CA, for a client to trust.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

// Identity is what a server presents: its certificate chain, leaf first, as
// DER, and the key that goes with the leaf.
type Identity struct {
	Chain [][]byte
	Key   crypto.Signer
}

// Leaf parses the first certificate of the chain.
func (id *Identity) Leaf() (*x509.Certificate, error) {
	if len(id.Chain) == 0 {
		return nil, errors.New("certs: an identity with no certificate")
	}
	return x509.ParseCertificate(id.Chain[0])
}

// IssueServer signs a server certificate for DNS names and IP addresses,
// valid from an hour before now for the given time.
func (ca *CA) IssueServer(names []string, kind KeyKind, now time.Time, valid time.Duration) (*Identity, error) {
	return ca.issue(names, kind, now, valid, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

func (ca *CA) issue(names []string, kind KeyKind, now time.Time, valid time.Duration, usages []x509.ExtKeyUsage) (*Identity, error) {
	if len(names) == 0 {
		return nil, errors.New("certs: a server certificate needs at least one name")
	}
	key, err := GenerateKey(kind)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(valid),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		return nil, err
	}
	return &Identity{Chain: [][]byte{der}, Key: key}, nil
}

// EncodeCertificate returns the PEM of one DER certificate.
func EncodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// EncodeKey returns the PEM (PKCS #8) of a private key.
func EncodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseCertificates reads every CERTIFICATE block of a PEM file as DER.
func ParseCertificates(data []byte) ([][]byte, error) {
	var out [][]byte
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("certs: %w", err)
		}
		out = append(out, block.Bytes)
	}
	if len(out) == 0 {
		return nil, errors.New("certs: no certificate in the PEM data")
	}
	return out, nil
}

// ParseKey reads a PKCS #8, PKCS #1 or SEC 1 private key.
func ParseKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("certs: no private key in the PEM data")
		}
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("certs: %w", err)
			}
			if s, ok := k.(crypto.Signer); ok {
				return s, nil
			}
			return nil, errors.New("certs: the key cannot sign")
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		}
	}
}

// LoadIdentity reads a certificate chain file and a key file, and checks that
// the key belongs to the first certificate.
func LoadIdentity(certFile, keyFile string) (*Identity, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	chain, err := ParseCertificates(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := ParseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	id := &Identity{Chain: chain, Key: key}
	leaf, err := id.Leaf()
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, errors.New("certs: the key does not match the certificate")
	}
	return id, nil
}

type equaler interface{ Equal(crypto.PublicKey) bool }

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if e, ok := a.(equaler); ok {
		return e.Equal(b)
	}
	return false
}

// WriteFiles writes the CA certificate and key, and a server certificate and
// key, into dir: ca.pem, ca.key, server.pem, server.key. Keys are readable
// by their owner only.
func WriteFiles(dir string, ca *CA, server *Identity) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	caKey, err := EncodeKey(ca.Key)
	if err != nil {
		return err
	}
	srvKey, err := EncodeKey(server.Key)
	if err != nil {
		return err
	}
	var chain []byte
	for _, der := range server.Chain {
		chain = append(chain, EncodeCertificate(der)...)
	}
	for name, c := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"ca.pem":     {EncodeCertificate(ca.DER), 0o644},
		"ca.key":     {caKey, 0o600},
		"server.pem": {chain, 0o644},
		"server.key": {srvKey, 0o600},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), c.data, c.mode); err != nil {
			return err
		}
	}
	return nil
}

// nextCertificate returns the next CERTIFICATE block of PEM data.
func nextCertificate(data []byte) (der, rest []byte, ok bool) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, nil, false
		}
		if block.Type == "CERTIFICATE" {
			return block.Bytes, data, true
		}
	}
}

// IssueClient signs a certificate for a client to present: like a server
// certificate, but for the given extended key usages.
func (ca *CA) IssueClient(names []string, kind KeyKind, now time.Time, valid time.Duration, usages ...x509.ExtKeyUsage) (*Identity, error) {
	return ca.issue(names, kind, now, valid, usages)
}
