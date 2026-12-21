package certs

import (
	"crypto/x509"
	"os"
	"os/exec"
	"runtime"
)

// SystemRoots reads the certificates the operating system ships as trusted.
// The standard library keeps its pool opaque, so they are read from where the
// system keeps them: the system root keychain on macOS, the usual bundle files
// elsewhere; SSL_CERT_FILE overrides both. The operating system's own
// verifier also applies trust settings, distrust lists and revocation, which
// this does not; a real client should use that.
func SystemRoots() ([]*x509.Certificate, error) {
	var pems [][]byte
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pems = append(pems, b)
	} else if runtime.GOOS == "darwin" {
		// Only the roots Apple ships. The other keychains hold certificates
		// that are present but not necessarily trusted for TLS, and their
		// per-certificate trust settings are not applied here.
		out, err := exec.Command("security", "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain").Output()
		if err != nil {
			return nil, err
		}
		pems = append(pems, out)
	} else {
		for _, f := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
			if b, err := os.ReadFile(f); err == nil {
				pems = append(pems, b)
				break
			}
		}
	}
	var out []*x509.Certificate
	for _, p := range pems {
		for _, der := range parseLoose(p) {
			if c, err := x509.ParseCertificate(der); err == nil {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 {
		return nil, errNoRoots
	}
	return out, nil
}

// parseLoose reads every CERTIFICATE block, skipping what does not parse,
// since a system bundle holds a few certificates the parser refuses.
func parseLoose(data []byte) [][]byte {
	var out [][]byte
	for {
		der, rest, ok := nextCertificate(data)
		if !ok {
			return out
		}
		out = append(out, der)
		data = rest
	}
}
