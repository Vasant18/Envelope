package certs

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// A certificate chain is checked here by hand, the way a TLS client must:
// build a path from the server's leaf to a certificate the client trusts,
// and check every link. crypto/x509 does the parsing and the arithmetic of
// signatures; every decision about what a link must satisfy is in this file.
// The tests run it against x509.Verify on thousands of generated chains and
// require the same answer.
//
// Not checked: revocation (no CRL or OCSP), and name constraints, which are
// refused outright rather than half-applied.

// VerifyKind says why a chain was refused.
type VerifyKind int

const (
	UnknownAuthority VerifyKind = iota + 1
	Expired
	NotYetValid
	NameMismatch
	NotAuthorized // a certificate that signs another is not allowed to
	TooManyIntermediates
	IncompatibleUsage
	UnhandledCritical
	NameConstraints
	BadSignature
	BadChain // nothing to verify, or too deep
)

func (k VerifyKind) String() string {
	return [...]string{"", "unknown authority", "expired", "not yet valid", "name mismatch", "not authorized to sign", "too many intermediates", "incompatible key usage", "unhandled critical extension", "name constraints", "bad signature", "bad chain"}[k]
}

// VerifyError is a chain that was refused.
type VerifyError struct {
	Kind   VerifyKind
	Reason string
}

func (e *VerifyError) Error() string { return "certs: " + e.Kind.String() + ": " + e.Reason }

func refuse(k VerifyKind, format string, args ...any) error {
	return &VerifyError{Kind: k, Reason: fmt.Sprintf(format, args...)}
}

// VerifyOptions say what to check a chain against.
type VerifyOptions struct {
	Roots         []*x509.Certificate // the certificates trusted
	Intermediates []*x509.Certificate // extra candidates, besides what the peer sent
	DNSName       string              // a host name or an IP address; empty skips the name check
	Now           time.Time           // default: the current time
	Usage         x509.ExtKeyUsage    // ExtKeyUsageServerAuth or ExtKeyUsageClientAuth
}

const (
	maxDepth        = 10
	maxPeerCerts    = 20  // certificates accepted from the peer
	maxSignatureOps = 100 // signature checks one verification may spend
)

// weak says whether a signature algorithm is one TLS must not trust.
// CheckSignature itself still accepts SHA-1, so it is refused here.
func weak(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// VerifyChain checks a chain, leaf first, as DER. It returns the path that
// was built, from the leaf to the trusted certificate that ends it.
func VerifyChain(chain [][]byte, opts VerifyOptions) ([]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, refuse(BadChain, "no certificate")
	}
	if len(chain) > maxPeerCerts {
		return nil, refuse(BadChain, "%d certificates, at most %d are accepted", len(chain), maxPeerCerts)
	}
	var certs []*x509.Certificate
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(BadChain, "certificate %d: %v", i, err)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if opts.DNSName != "" {
		if err := MatchName(leaf, opts.DNSName); err != nil {
			return nil, err
		}
	}
	candidates := append(append([]*x509.Certificate(nil), certs[1:]...), opts.Intermediates...)
	v := &verifier{roots: opts.Roots, inter: candidates, now: now, usage: opts.Usage}

	// The first error is not the most useful one: a path that fails late
	// (an expired intermediate) beats one that fails at once (no issuer).
	// The deepest failure is kept.
	path, err := v.build([]*x509.Certificate{leaf})
	if err != nil {
		return nil, err
	}
	return path, nil
}

type verifier struct {
	roots []*x509.Certificate
	inter []*x509.Certificate
	now   time.Time
	usage x509.ExtKeyUsage

	best      error
	bestDepth int
	spent     int // signature checks made
}

func (v *verifier) note(depth int, err error) {
	if v.best == nil || depth > v.bestDepth {
		v.best, v.bestDepth = err, depth
	}
}

func (v *verifier) build(path []*x509.Certificate) ([]*x509.Certificate, error) {
	if res := v.search(path); res != nil {
		return res, nil
	}
	if v.best != nil {
		return nil, v.best
	}
	return nil, refuse(UnknownAuthority, "no path to a trusted certificate")
}

// search extends a path from the leaf toward a root, depth first.
func (v *verifier) search(path []*x509.Certificate) []*x509.Certificate {
	cur := path[len(path)-1]
	if len(path) > maxDepth {
		v.note(len(path), refuse(BadChain, "a chain of more than %d certificates", maxDepth))
		return nil
	}
	if err := v.checkValidity(cur); err != nil {
		v.note(len(path), err)
		return nil
	}
	if err := checkCritical(cur); err != nil {
		v.note(len(path), err)
		return nil
	}
	if err := checkUsage(cur, v.usage); err != nil {
		v.note(len(path), err)
		return nil
	}

	// A certificate that is itself trusted ends the path.
	for _, r := range v.roots {
		if bytes.Equal(r.Raw, cur.Raw) {
			return path
		}
	}
	// Otherwise, a trusted or intermediate certificate that issued it continues it.
	try := func(parent *x509.Certificate, trusted bool) []*x509.Certificate {
		if !bytes.Equal(cur.RawIssuer, parent.RawSubject) {
			return nil
		}
		if onPath(path, parent) {
			return nil
		}
		if weak(cur.SignatureAlgorithm) {
			v.note(len(path), refuse(BadSignature, "%s is signed with %s, which is not trusted", name(cur), cur.SignatureAlgorithm))
			return nil
		}
		if v.spent >= maxSignatureOps {
			v.note(len(path), refuse(BadChain, "more than %d signature checks: the chain is too tangled", maxSignatureOps))
			return nil
		}
		v.spent++
		if err := parent.CheckSignature(cur.SignatureAlgorithm, cur.RawTBSCertificate, cur.Signature); err != nil {
			if trusted {
				// A root with the right name but the wrong key is a different
				// authority that happens to share a name: not trusted.
				v.note(len(path), refuse(UnknownAuthority, "%s claims %s as its issuer but is not signed by the trusted one: %v", name(cur), name(parent), err))
			} else {
				v.note(len(path), refuse(BadSignature, "%s is not signed by %s: %v", name(cur), name(parent), err))
			}
			return nil
		}
		if err := v.checkIssuer(parent, len(path)-1); err != nil {
			v.note(len(path), err)
			return nil
		}
		if trusted {
			if err := v.checkValidity(parent); err != nil {
				v.note(len(path)+1, err)
				return nil
			}
			if err := checkCritical(parent); err != nil {
				v.note(len(path)+1, err)
				return nil
			}
			if err := checkUsage(parent, v.usage); err != nil {
				v.note(len(path)+1, err)
				return nil
			}
			return append(append([]*x509.Certificate(nil), path...), parent)
		}
		return v.search(append(append([]*x509.Certificate(nil), path...), parent))
	}
	for _, r := range v.roots {
		if res := try(r, true); res != nil {
			return res
		}
	}
	for _, c := range v.inter {
		if res := try(c, false); res != nil {
			return res
		}
	}
	v.note(len(path), refuse(UnknownAuthority, "%s is issued by %q, which is not trusted", name(cur), cur.Issuer.String()))
	return nil
}

func onPath(path []*x509.Certificate, c *x509.Certificate) bool {
	for _, p := range path {
		if bytes.Equal(p.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func name(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return fmt.Sprintf("%q", c.Subject.CommonName)
	}
	return fmt.Sprintf("%q", c.Subject.String())
}

func (v *verifier) checkValidity(c *x509.Certificate) error {
	if v.now.Before(c.NotBefore) {
		return refuse(NotYetValid, "%s is valid from %s", name(c), c.NotBefore.Format(time.RFC3339))
	}
	if v.now.After(c.NotAfter) {
		return refuse(Expired, "%s expired %s", name(c), c.NotAfter.Format(time.RFC3339))
	}
	return nil
}

func checkCritical(c *x509.Certificate) error {
	if len(c.UnhandledCriticalExtensions) > 0 {
		return refuse(UnhandledCritical, "%s has a critical extension %v this code does not understand", name(c), c.UnhandledCriticalExtensions[0])
	}
	return nil
}

// checkUsage applies a certificate's extended key usage: if it names any, the
// one wanted (or "any") must be among them.
func checkUsage(c *x509.Certificate, want x509.ExtKeyUsage) error {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return nil
	}
	for _, u := range c.ExtKeyUsage {
		if u == want || u == x509.ExtKeyUsageAny {
			return nil
		}
	}
	return refuse(IncompatibleUsage, "%s is not for this use", name(c))
}

// checkIssuer is what a certificate must be to sign another. below is the
// number of intermediate certificates between it and the leaf.
func (v *verifier) checkIssuer(c *x509.Certificate, below int) error {
	if !c.BasicConstraintsValid || !c.IsCA {
		return refuse(NotAuthorized, "%s is not a CA", name(c))
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return refuse(NotAuthorized, "%s may not sign certificates", name(c))
	}
	if len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains)+len(c.PermittedIPRanges)+len(c.ExcludedIPRanges)+
		len(c.PermittedEmailAddresses)+len(c.ExcludedEmailAddresses)+len(c.PermittedURIDomains)+len(c.ExcludedURIDomains) > 0 {
		return refuse(NameConstraints, "%s carries name constraints, which this code does not apply", name(c))
	}
	if c.MaxPathLen >= 0 && (c.MaxPathLen > 0 || c.MaxPathLenZero) && below > c.MaxPathLen {
		return refuse(TooManyIntermediates, "%s allows %d intermediates below it, the chain has %d", name(c), c.MaxPathLen, below)
	}
	return nil
}

// MatchName checks that a certificate is valid for a host name or an IP
// address. Only subject alternative names count: the common name does not.
func MatchName(c *x509.Certificate, host string) error {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		for _, a := range c.IPAddresses {
			if a.Equal(ip) {
				return nil
			}
		}
		return refuse(NameMismatch, "the certificate is not valid for %s", host)
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pattern := range c.DNSNames {
		if matchDNS(strings.ToLower(strings.TrimSuffix(pattern, ".")), h) {
			return nil
		}
	}
	return refuse(NameMismatch, "the certificate is not valid for %s", host)
}

// matchDNS compares a SAN pattern with a host name label by label. A
// wildcard is a whole leftmost label, stands for exactly one label, and needs
// at least two labels after it, so "*.com" matches nothing.
func matchDNS(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	pl, hl := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(pl) != len(hl) {
		return false
	}
	for i := range pl {
		if i == 0 && pl[0] == "*" {
			if len(pl) < 3 || hl[0] == "" {
				return false
			}
			continue
		}
		if strings.Contains(pl[i], "*") || pl[i] != hl[i] || pl[i] == "" {
			return false
		}
	}
	return true
}

var errNoRoots = errors.New("certs: no system root certificates found")
