package tls13

import (
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/record"
)

// A client's certificates come from a CA of their own, so that a server
// trusting its clients does not also trust its own server certificates.
func clientPKI(t *testing.T) (*certs.CA, *certs.Identity) {
	t.Helper()
	ca, err := certs.NewCA("Client CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	id, err := ca.IssueServer([]string{"client.test"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca, id
}

// clientAuthUsage re-issues an identity for client authentication: the test
// CA gives server certificates, so the extended key usage is changed by hand.
func clientCert(t *testing.T, ca *certs.CA, kind certs.KeyKind, issued time.Time, valid time.Duration, usages ...x509.ExtKeyUsage) *certs.Identity {
	t.Helper()
	id, err := ca.IssueClient([]string{"client.test"}, kind, issued, valid, usages...)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMutualTLS(t *testing.T) {
	ca, ids := testPKI(t)
	cca, _ := clientPKI(t)
	serverCfg := func(mode ClientAuthMode) *ServerConfig {
		return &ServerConfig{Identity: ids[certs.ECDSAP256], ClientAuth: mode, ClientRoots: []*x509.Certificate{cca.Cert}}
	}
	clientCfg := func(id *certs.Identity) *ClientConfig {
		return &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, Identity: id}
	}

	for _, kind := range []certs.KeyKind{certs.ECDSAP256, certs.ECDSAP384, certs.Ed25519, certs.RSA2048} {
		t.Run("a client with a "+string(kind)+" key", func(t *testing.T) {
			id := clientCert(t, cca, kind, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
			client, server, cerr, serr := pair(t, serverCfg(RequireClientCert), clientCfg(id))
			if cerr != nil || serr != nil {
				t.Fatalf("client: %v, server: %v", cerr, serr)
			}
			st := server.ConnectionState()
			if len(st.PeerCertificates) != 1 || len(st.VerifiedChain) != 2 || st.PeerCertificates[0].Subject.CommonName != "client.test" {
				t.Errorf("server's view of the client: %+v", st)
			}
			if len(client.ConnectionState().VerifiedChain) != 2 {
				t.Error("the client did not verify the server")
			}
			go client.Write([]byte("authenticated"))
			buf := make([]byte, 13)
			if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "authenticated" {
				t.Fatalf("%q %v", buf, err)
			}
		})
	}

	t.Run("a client with nothing to send, when the server only asks", func(t *testing.T) {
		client, server, cerr, serr := pair(t, serverCfg(RequestClientCert), clientCfg(nil))
		if cerr != nil || serr != nil {
			t.Fatalf("%v %v", cerr, serr)
		}
		if len(server.ConnectionState().PeerCertificates) != 0 {
			t.Error("a certificate came from nowhere")
		}
		go client.Write([]byte("hi"))
		if _, err := io.ReadFull(server, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a server that does not ask is not given one", func(t *testing.T) {
		id := clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
		_, server, cerr, serr := pair(t, serverCfg(NoClientCert), clientCfg(id))
		if cerr != nil || serr != nil || len(server.ConnectionState().PeerCertificates) != 0 {
			t.Fatalf("%v %v", cerr, serr)
		}
	})

	// The refusals. The client's handshake has finished by the time the server
	// answers, so the client learns of the refusal on its first read.
	id := clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
	otherCA, _ := certs.NewCA("Other client CA", time.Now())
	refusals := []struct {
		name  string
		cfg   *ClientConfig
		mode  ClientAuthMode
		alert record.AlertDescription
	}{
		{"no certificate, when one is required", clientCfg(nil), RequireClientCert, record.CertificateRequired},
		{"a certificate from an unknown CA", clientCfg(clientCert(t, otherCA, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)), RequireClientCert, record.UnknownCA},
		{"an expired certificate", clientCfg(clientCert(t, cca, certs.ECDSAP256, time.Now().AddDate(-1, 0, 0), time.Hour, x509.ExtKeyUsageClientAuth)), RequireClientCert, record.CertificateExpired},
		{"a certificate for servers only", clientCfg(clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageServerAuth)), RequireClientCert, record.BadCertificate},
		{"a signature made by someone else's key", clientCfg(&certs.Identity{Chain: id.Chain, Key: wrongSigner{id.Key}}), RequireClientCert, record.DecryptError},
		{"a certificate from an unknown CA, when it is only asked for", clientCfg(clientCert(t, otherCA, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)), RequestClientCert, record.UnknownCA},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pipeConns(t)
			client, server := ClientConn(a, tc.cfg), Server(b, serverCfg(tc.mode))
			done := make(chan error, 1)
			go func() { done <- server.Handshake() }()
			if err := client.Handshake(); err != nil {
				t.Fatalf("the client's handshake failed before the server could answer: %v", err)
			}
			var ae *record.AlertError
			if _, err := client.Read(make([]byte, 1)); !errors.As(err, &ae) || ae.Description != tc.alert {
				t.Errorf("the client read %v, want alert %s", err, tc.alert)
			}
			if d, ok := alertOf(<-done); !ok || d != tc.alert {
				t.Errorf("the server refused with alert %s (%v), want %s", d, ok, tc.alert)
			}
		})
	}
}

// wrongSigner signs, but not with the key it says it has: a certificate's
// holder who cannot prove it.
type wrongSigner struct{ crypto.Signer }

func (w wrongSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := w.Signer.Sign(r, digest, opts)
	if err == nil {
		sig[len(sig)/2] ^= 1
	}
	return sig, err
}

func TestAServerThatAsksNeedsRootsToCheckAgainst(t *testing.T) {
	ca, ids := testPKI(t)
	_, _, cerr, serr := pair(t, &ServerConfig{Identity: ids[certs.ECDSAP256], ClientAuth: RequireClientCert}, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}})
	if serr == nil || cerr == nil {
		t.Fatalf("%v %v", cerr, serr)
	}
}
