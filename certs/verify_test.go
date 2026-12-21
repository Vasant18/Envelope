package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type node struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue signs tmpl's public key with signer, naming parent as the issuer.
func issue(t testing.TB, tmpl *x509.Certificate, subjectKey *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(int64(mrand.Intn(1 << 30)))
	}
	if parent == nil {
		parent = tmpl
	}
	// CreateCertificate insists the signer is the parent's key. A copy of the
	// parent that claims the signer's key lets a test sign under another
	// key's authority, which is how a forged certificate is made.
	claimed := *parent
	claimed.PublicKey = &signer.PublicKey
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &claimed, &subjectKey.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func goVerify(leaf *x509.Certificate, inter, roots []*x509.Certificate, host string, usage x509.ExtKeyUsage) error {
	ip, rp := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range inter {
		ip.AddCert(c)
	}
	for _, c := range roots {
		rp.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: rp, Intermediates: ip, DNSName: host, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err
}

func ders(cs ...*x509.Certificate) [][]byte {
	var out [][]byte
	for _, c := range cs {
		out = append(out, c.Raw)
	}
	return out
}

// A simple three-link chain: what a real site presents.
type pki struct {
	root, inter, leaf *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
}

func simplePKI(t testing.TB, mut func(root, inter, leaf *x509.Certificate)) pki {
	rk, ik, lk := newKey(t), newKey(t), newKey(t)
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.AddDate(-5, 0, 0), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}
	inter := &x509.Certificate{Subject: pkix.Name{CommonName: "Intermediate"}, NotBefore: now.AddDate(-2, 0, 0), NotAfter: now.AddDate(2, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "example.test"}, DNSNames: []string{"example.test", "*.wild.test"},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.7")}, NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if mut != nil {
		mut(root, inter, leaf)
	}
	r := issue(t, root, rk, nil, rk)
	i := issue(t, inter, ik, r, rk)
	l := issue(t, leaf, lk, i, ik)
	return pki{r, i, l, rk, ik}
}

func TestAnOrdinaryChainVerifiesAndReturnsItsPath(t *testing.T) {
	p := simplePKI(t, nil)
	path, err := VerifyChain(ders(p.leaf, p.inter), VerifyOptions{Roots: []*x509.Certificate{p.root}, DNSName: "example.test", Now: now, Usage: x509.ExtKeyUsageServerAuth})
	if err != nil {
		t.Fatal(err)
	}
	if len(path) != 3 || path[0] != nil && path[2].Subject.CommonName != "Root" {
		t.Errorf("path of %d", len(path))
	}
}

// Each fault, one at a time, against what the standard library says. The
// kind is ours: the standard library only says it refused.
func TestEachFaultIsRefusedAsX509Refuses(t *testing.T) {
	type fault struct {
		name string
		mut  func(root, inter, leaf *x509.Certificate)
		host string
		kind VerifyKind
	}
	faults := []fault{
		{"leaf expired", func(r, i, l *x509.Certificate) { l.NotAfter = now.AddDate(0, 0, -1) }, "example.test", Expired},
		{"leaf not yet valid", func(r, i, l *x509.Certificate) { l.NotBefore = now.AddDate(0, 0, 1) }, "example.test", NotYetValid},
		{"intermediate expired", func(r, i, l *x509.Certificate) { i.NotAfter = now.AddDate(0, 0, -1) }, "example.test", Expired},
		{"root expired", func(r, i, l *x509.Certificate) { r.NotAfter = now.AddDate(0, 0, -1) }, "example.test", Expired},
		{"wrong name", nil, "other.test", NameMismatch},
		{"a name only in the common name", func(r, i, l *x509.Certificate) { l.DNSNames = []string{"somewhere.test"} }, "example.test", NameMismatch},
		{"wildcard covers one label only", nil, "a.b.wild.test", NameMismatch},
		{"wildcard does not cover the bare name", nil, "wild.test", NameMismatch},
		{"intermediate is not a CA", func(r, i, l *x509.Certificate) { i.IsCA = false }, "example.test", NotAuthorized},
		{"intermediate may not sign", func(r, i, l *x509.Certificate) { i.KeyUsage = x509.KeyUsageDigitalSignature }, "example.test", NotAuthorized},
		{"no basic constraints on the intermediate", func(r, i, l *x509.Certificate) { i.BasicConstraintsValid = false; i.IsCA = false }, "example.test", NotAuthorized},
		{"path length 0 under the root", func(r, i, l *x509.Certificate) { r.MaxPathLen, r.MaxPathLenZero = 0, true }, "example.test", TooManyIntermediates},
		{"leaf for client authentication only", func(r, i, l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "example.test", IncompatibleUsage},
		{"intermediate for email only", func(r, i, l *x509.Certificate) { i.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection} }, "example.test", IncompatibleUsage},
		{"a critical extension nobody knows", func(r, i, l *x509.Certificate) {
			l.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
		}, "example.test", UnhandledCritical},
	}
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			p := simplePKI(t, f.mut)
			opts := VerifyOptions{Roots: []*x509.Certificate{p.root}, DNSName: f.host, Now: now, Usage: x509.ExtKeyUsageServerAuth}
			_, ours := VerifyChain(ders(p.leaf, p.inter), opts)
			theirs := goVerify(p.leaf, []*x509.Certificate{p.inter}, []*x509.Certificate{p.root}, f.host, x509.ExtKeyUsageServerAuth)
			if theirs == nil {
				t.Fatal("the standard library accepts this chain: the fault is not one")
			}
			var ve *VerifyError
			if !errors.As(ours, &ve) || ve.Kind != f.kind {
				t.Errorf("ours: %v, want kind %s", ours, f.kind)
			}
		})
	}
}

func TestSuccessCasesMatchX509(t *testing.T) {
	cases := []struct {
		name string
		mut  func(root, inter, leaf *x509.Certificate)
		host string
	}{
		{"the name", nil, "example.test"},
		{"upper case and a trailing dot", nil, "EXAMPLE.test."},
		{"a wildcard", nil, "anything.wild.test"},
		{"an address", nil, "192.0.2.7"},
		{"no extended key usage anywhere", func(r, i, l *x509.Certificate) { l.ExtKeyUsage = nil }, "example.test"},
		{"any usage on the intermediate", func(r, i, l *x509.Certificate) { i.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, "example.test"},
		{"server auth on the intermediate", func(r, i, l *x509.Certificate) { i.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, "example.test"},
		{"path length 1 under the root", func(r, i, l *x509.Certificate) { r.MaxPathLen = 1 }, "example.test"},
		{"path length 0 on the intermediate", func(r, i, l *x509.Certificate) { i.MaxPathLen, i.MaxPathLenZero = 0, true }, "example.test"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := simplePKI(t, c.mut)
			opts := VerifyOptions{Roots: []*x509.Certificate{p.root}, DNSName: c.host, Now: now, Usage: x509.ExtKeyUsageServerAuth}
			if _, err := VerifyChain(ders(p.leaf, p.inter), opts); err != nil {
				t.Errorf("ours: %v", err)
			}
			if err := goVerify(p.leaf, []*x509.Certificate{p.inter}, []*x509.Certificate{p.root}, c.host, x509.ExtKeyUsageServerAuth); err != nil {
				t.Errorf("the standard library refuses: %v", err)
			}
		})
	}
}

func TestChainShapes(t *testing.T) {
	p := simplePKI(t, nil)
	roots := []*x509.Certificate{p.root}
	opts := VerifyOptions{Roots: roots, DNSName: "example.test", Now: now, Usage: x509.ExtKeyUsageServerAuth}

	t.Run("the server sends the root as well", func(t *testing.T) {
		if _, err := VerifyChain(ders(p.leaf, p.inter, p.root), opts); err != nil {
			t.Error(err)
		}
	})
	t.Run("the intermediate is missing", func(t *testing.T) {
		_, err := VerifyChain(ders(p.leaf), opts)
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Kind != UnknownAuthority {
			t.Errorf("%v", err)
		}
		if goVerify(p.leaf, nil, roots, "example.test", x509.ExtKeyUsageServerAuth) == nil {
			t.Error("the standard library accepted it")
		}
	})
	t.Run("the intermediate comes from elsewhere", func(t *testing.T) {
		o := opts
		o.Intermediates = []*x509.Certificate{p.inter}
		if _, err := VerifyChain(ders(p.leaf), o); err != nil {
			t.Error(err)
		}
	})
	t.Run("an unrelated certificate in the chain is ignored", func(t *testing.T) {
		other := simplePKI(t, nil)
		if _, err := VerifyChain(ders(p.leaf, other.inter, p.inter), opts); err != nil {
			t.Error(err)
		}
	})
	t.Run("a leaf that is itself trusted", func(t *testing.T) {
		o := opts
		o.Roots = []*x509.Certificate{p.leaf}
		if _, err := VerifyChain(ders(p.leaf), o); err != nil {
			t.Error(err)
		}
	})
	t.Run("the wrong root", func(t *testing.T) {
		other := simplePKI(t, nil)
		o := opts
		o.Roots = []*x509.Certificate{other.root}
		if _, err := VerifyChain(ders(p.leaf, p.inter), o); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("no roots", func(t *testing.T) {
		o := opts
		o.Roots = nil
		if _, err := VerifyChain(ders(p.leaf, p.inter), o); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("a signature by another key under the right name", func(t *testing.T) {
		// A certificate that claims the intermediate as issuer, signed by a stranger.
		stranger := newKey(t)
		forged := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "example.test"}, DNSNames: []string{"example.test"},
			NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0)}, newKey(t), p.inter, stranger)
		_, err := VerifyChain(ders(forged, p.inter), opts)
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Kind != BadSignature {
			t.Errorf("%v", err)
		}
		if goVerify(forged, []*x509.Certificate{p.inter}, roots, "example.test", x509.ExtKeyUsageServerAuth) == nil {
			t.Error("the standard library accepted it")
		}
	})
	t.Run("a chain that loops", func(t *testing.T) {
		// Two certificates that each name the other as issuer.
		ka, kb := newKey(t), newKey(t)
		ta := &x509.Certificate{Subject: pkix.Name{CommonName: "A"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}
		tb := &x509.Certificate{Subject: pkix.Name{CommonName: "B"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}
		ca0 := issue(t, ta, ka, tb, kb) // A issued by B's name and key
		cb0 := issue(t, tb, kb, ta, ka)
		leaf := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"example.test"}, NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0)}, newKey(t), ca0, kb)
		_ = cb0
		if _, err := VerifyChain(ders(leaf, ca0, cb0), opts); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("nothing to verify, and junk", func(t *testing.T) {
		if _, err := VerifyChain(nil, opts); err == nil {
			t.Error("an empty chain was accepted")
		}
		if _, err := VerifyChain([][]byte{{1, 2, 3}}, opts); err == nil {
			t.Error("junk was accepted")
		}
	})
	t.Run("too deep", func(t *testing.T) {
		keys := []*ecdsa.PrivateKey{newKey(t)}
		root := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "r"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}, keys[0], nil, keys[0])
		parent, pk := root, keys[0]
		var chain []*x509.Certificate
		for i := 0; i < maxDepth+2; i++ {
			k := newKey(t)
			c := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: fmt.Sprintf("i%d", i)}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}, k, parent, pk)
			chain = append([]*x509.Certificate{c}, chain...)
			parent, pk = c, k
		}
		leaf := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"example.test"}, NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0)}, newKey(t), parent, pk)
		all := append([]*x509.Certificate{leaf}, chain...)
		o := opts
		o.Roots = []*x509.Certificate{root}
		if _, err := VerifyChain(ders(all...), o); err == nil {
			t.Error("a chain deeper than the limit was accepted")
		}
	})
}

func TestNameConstraintsAreRefusedNotHalfApplied(t *testing.T) {
	p := simplePKI(t, func(r, i, l *x509.Certificate) {
		i.PermittedDNSDomains = []string{"example.test"}
		i.PermittedDNSDomainsCritical = true
		l.DNSNames, l.IPAddresses = []string{"example.test"}, nil
	})
	// The standard library applies them and accepts this chain.
	if err := goVerify(p.leaf, []*x509.Certificate{p.inter}, []*x509.Certificate{p.root}, "example.test", x509.ExtKeyUsageServerAuth); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyChain(ders(p.leaf, p.inter), VerifyOptions{Roots: []*x509.Certificate{p.root}, DNSName: "example.test", Now: now, Usage: x509.ExtKeyUsageServerAuth})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != NameConstraints {
		t.Errorf("%v", err)
	}
}

func TestMatchName(t *testing.T) {
	c := &x509.Certificate{DNSNames: []string{"example.test", "*.wild.test", "*.com", "a*.bad.test", "UPPER.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::1")}}
	for host, want := range map[string]bool{
		"example.test": true, "Example.TEST": true, "example.test.": true, "x.wild.test": true, "wild.test": false, "a.b.wild.test": false,
		".wild.test": false, "example.com": false, "ax.bad.test": false, "upper.test": true, "other.test": false, "": false,
		"192.0.2.7": true, "192.0.2.8": false, "2001:db8::1": true, "[2001:db8::1]": true,
	} {
		if got := MatchName(c, host) == nil; got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}

// The property test: random chains with random faults, and every verdict
// must equal x509.Verify's.
func TestRandomChainsAgreeWithX509(t *testing.T) {
	r := mrand.New(mrand.NewSource(1))
	keys := make([]*ecdsa.PrivateKey, 12)
	for i := range keys {
		keys[i] = newKey(t)
	}
	hosts := []string{"a.test", "b.test", "www.a.test", "x.wild.test", "192.0.2.7", "y.a.test"}
	patterns := []string{"a.test", "b.test", "*.a.test", "*.wild.test", "www.a.test"}
	accepted, refused := 0, 0
	for n := 0; n < 5000; n++ {
		validity := func() (time.Time, time.Time) {
			switch p := r.Intn(100); {
			case p < 95:
				return now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0)
			case p < 97:
				return now.AddDate(-2, 0, 0), now.AddDate(0, 0, -1)
			default:
				return now.AddDate(0, 0, 1), now.AddDate(1, 0, 0)
			}
		}
		ca := func(cn string) *x509.Certificate {
			nb, na := validity()
			c := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na,
				IsCA: r.Intn(100) < 97, BasicConstraintsValid: r.Intn(100) < 98, MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign}
			switch r.Intn(10) {
			case 0:
				c.KeyUsage = x509.KeyUsageDigitalSignature
			case 1:
				c.KeyUsage = 0
			}
			switch r.Intn(8) {
			case 0:
				c.MaxPathLen, c.MaxPathLenZero = 0, true
			case 1:
				c.MaxPathLen = 1
			}
			switch r.Intn(10) {
			case 0:
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			case 1:
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			case 2:
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
			}
			if r.Intn(80) == 0 {
				c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: []byte{5, 0}}}
			}
			if !c.IsCA || !c.BasicConstraintsValid {
				// x509 will not write a path length on a certificate that is not a CA.
				c.MaxPathLen, c.MaxPathLenZero = -1, false
			}
			return c
		}
		depth := r.Intn(4)
		rootKey := keys[r.Intn(len(keys))]
		rootT := ca("root")
		rootT.NotBefore, rootT.NotAfter = now.AddDate(-5, 0, 0), now.AddDate(5, 0, 0)
		if r.Intn(10) == 0 {
			rootT.NotAfter = now.AddDate(0, 0, -1)
		}
		root := issue(t, rootT, rootKey, nil, rootKey)

		parent, parentKey := root, rootKey
		var inters []*x509.Certificate
		for i := 0; i < depth; i++ {
			k := keys[r.Intn(len(keys))]
			signer := parentKey
			if r.Intn(100) < 4 {
				signer = keys[r.Intn(len(keys))] // a wrong signature under the right name
			}
			c := issue(t, ca(fmt.Sprintf("int%d", i)), k, parent, signer)
			inters = append([]*x509.Certificate{c}, inters...)
			parent, parentKey = c, k
		}
		nb, na := validity()
		lt := &x509.Certificate{Subject: pkix.Name{CommonName: "leaf"}, NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature,
			DNSNames: []string{patterns[r.Intn(len(patterns))]}, IPAddresses: []net.IP{net.ParseIP("192.0.2.7")}}
		switch r.Intn(14) {
		case 0:
			lt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		case 1:
			lt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		case 2:
		default:
			lt.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		leaf := issue(t, lt, keys[r.Intn(len(keys))], parent, parentKey)

		// What the server sends, and what the client holds.
		var sent []*x509.Certificate
		var extra []*x509.Certificate
		for _, c := range inters {
			if r.Intn(100) < 8 {
				extra = append(extra, c) // missing from the chain, known to the client
			} else if r.Intn(100) < 8 {
				continue // missing everywhere
			} else {
				sent = append(sent, c)
			}
		}
		r.Shuffle(len(sent), func(i, j int) { sent[i], sent[j] = sent[j], sent[i] })
		if r.Intn(10) == 0 {
			sent = append(sent, root)
		}
		roots := []*x509.Certificate{root}
		if r.Intn(10) == 0 {
			roots = []*x509.Certificate{issue(t, ca("other"), keys[0], nil, keys[0])}
		}
		host := hosts[r.Intn(len(hosts))]
		if r.Intn(100) < 75 { // usually the name the leaf is for
			host = strings.Replace(lt.DNSNames[0], "*", "x", 1)
		}
		usage := x509.ExtKeyUsageServerAuth
		if r.Intn(8) == 0 {
			usage = x509.ExtKeyUsageClientAuth
		}

		_, ours := VerifyChain(ders(append([]*x509.Certificate{leaf}, sent...)...), VerifyOptions{Roots: roots, Intermediates: extra, DNSName: host, Now: now, Usage: usage})
		theirs := goVerify(leaf, append(append([]*x509.Certificate(nil), sent...), extra...), roots, host, usage)
		if (ours == nil) != (theirs == nil) {
			t.Fatalf("case %d: ours %v, x509 %v\n  host %s usage %d depth %d", n, ours, theirs, host, usage, depth)
		}
		if ours == nil {
			accepted++
		} else {
			refused++
		}
	}
	t.Logf("%d accepted, %d refused, all agreeing with x509.Verify", accepted, refused)
	if accepted < 600 || refused < 600 {
		t.Errorf("the generator is lopsided: %d accepted, %d refused", accepted, refused)
	}
}

func TestWeakSignaturesAreRefused(t *testing.T) {
	// x509 will sign with SHA-1 on request, and CheckSignature will verify it:
	// without the explicit refusal this chain would be accepted.
	p := simplePKI(t, func(r, i, l *x509.Certificate) { i.SignatureAlgorithm = x509.ECDSAWithSHA1 })
	if p.inter.SignatureAlgorithm != x509.ECDSAWithSHA1 {
		t.Fatalf("the intermediate is signed with %s", p.inter.SignatureAlgorithm)
	}
	if err := p.root.CheckSignature(x509.ECDSAWithSHA1, p.inter.RawTBSCertificate, p.inter.Signature); err != nil {
		t.Fatalf("CheckSignature does not verify SHA-1 here: %v", err)
	}
	if goVerify(p.leaf, []*x509.Certificate{p.inter}, []*x509.Certificate{p.root}, "example.test", x509.ExtKeyUsageServerAuth) == nil {
		t.Fatal("x509.Verify accepts a SHA-1 link")
	}
	_, err := VerifyChain(ders(p.leaf, p.inter), VerifyOptions{Roots: []*x509.Certificate{p.root}, DNSName: "example.test", Now: now, Usage: x509.ExtKeyUsageServerAuth})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != BadSignature {
		t.Errorf("%v", err)
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.PureEd25519, x509.SHA256WithRSAPSS} {
		if weak(alg) {
			t.Errorf("%s is refused", alg)
		}
	}
}

func TestATangledChainIsStoppedByTheBudget(t *testing.T) {
	// Nineteen certificates with one name and one key, each a valid signer of
	// the others, and a trusted root with the same name and another key. Every
	// ordering of them is a path that fails only at the root, so an unbounded
	// search takes factorial time.
	ka := newKey(t)
	mk := func(key *ecdsa.PrivateKey) *x509.Certificate {
		return issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "same"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}, key, nil, key)
	}
	var crowd []*x509.Certificate
	for i := 0; i < 19; i++ {
		crowd = append(crowd, mk(ka))
	}
	leaf := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"example.test"}, NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 1, 0)},
		newKey(t), crowd[0], ka)
	v := &verifier{roots: []*x509.Certificate{mk(newKey(t))}, inter: crowd, now: now, usage: x509.ExtKeyUsageServerAuth}
	done := make(chan []*x509.Certificate, 1)
	go func() { done <- v.search([]*x509.Certificate{leaf}) }()
	select {
	case res := <-done:
		if res != nil {
			t.Fatal("accepted")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the search did not stop: there is no bound on the work")
	}
	if v.spent != maxSignatureOps {
		t.Errorf("%d signature checks, budget %d", v.spent, maxSignatureOps)
	}
	var ve *VerifyError
	if !errors.As(v.best, &ve) {
		t.Errorf("%v", v.best)
	}
	if _, err := VerifyChain(make([][]byte, maxPeerCerts+1), VerifyOptions{}); err == nil {
		t.Error("more certificates than the limit were accepted")
	}
}

func TestARootWithTheRightNameAndAnotherKeyIsAnUnknownAuthority(t *testing.T) {
	p := simplePKI(t, nil)
	// An impostor root: the same subject name, a different key.
	k := newKey(t)
	impostor := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.AddDate(-5, 0, 0), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: -1}, k, nil, k)
	_, err := VerifyChain(ders(p.leaf, p.inter), VerifyOptions{Roots: []*x509.Certificate{impostor}, DNSName: "example.test", Now: now, Usage: x509.ExtKeyUsageServerAuth})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != UnknownAuthority {
		t.Errorf("%v", err)
	}
}
