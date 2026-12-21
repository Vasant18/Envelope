package tls13

import (
	"crypto/x509"
	"fmt"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// checkPeerChain parses the certificates a peer sent and, unless insecure,
// verifies the chain against roots for a use, and for a host name when name
// is not empty. It returns the chain as sent and the verified path.
func checkPeerChain(cm *handshake.Certificate, roots []*x509.Certificate, now func() time.Time, usage x509.ExtKeyUsage, name string, insecure bool) (peer, verified []*x509.Certificate, err error) {
	var ders [][]byte
	for i, e := range cm.Chain {
		// No extension was offered or asked for, so none may come back.
		if len(e.Extensions) > 0 {
			return nil, nil, &record.Error{Alert: record.UnsupportedExtension, Reason: fmt.Sprintf("certificate %d carries %s, which was not asked for", i, handshake.ExtensionName(e.Extensions[0].Type))}
		}
		c, err := x509.ParseCertificate(e.DER)
		if err != nil {
			return nil, nil, &CertificateError{Alert: record.BadCertificate, Err: fmt.Errorf("certificate %d: %w", i, err)}
		}
		peer = append(peer, c)
		ders = append(ders, e.DER)
	}
	if insecure {
		return peer, nil, nil
	}
	at := time.Now()
	if now != nil {
		at = now()
	}
	verified, err = certs.VerifyChain(ders, certs.VerifyOptions{Roots: roots, DNSName: name, Now: at, Usage: usage})
	if err != nil {
		return nil, nil, certificateFault(err)
	}
	return peer, verified, nil
}

// checkCertificateVerify checks a CertificateVerify against the certificate
// just sent: the scheme must be one that was offered, the key must be able to
// make it, and the signature must be over the transcript so far. A bad
// signature is decrypt_error.
func checkCertificateVerify(msg record.Message, leaf *x509.Certificate, fromServer bool, transcriptHash []byte) error {
	cv, err := handshake.ParseCertificateVerify(msg.Body)
	if err != nil {
		return err
	}
	if !contains(signatureAlgorithms, cv.Scheme) {
		return &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("signature scheme %s was not offered", handshake.SignatureSchemeName(cv.Scheme))}
	}
	if err := Verify(leaf.PublicKey, cv.Scheme, SignedContent(fromServer, transcriptHash), cv.Signature); err != nil {
		return &record.Error{Alert: record.DecryptError, Reason: "CertificateVerify: " + err.Error()}
	}
	return nil
}
