package handshake

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/record"
)

func trace(t *testing.T) *rfc8448.Trace {
	t.Helper()
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func body(m []byte) []byte { return m[record.MessageHeaderLen:] }

// RFC 8448 prints a real server's flight. Decoding each message and encoding
// it again must give the printed bytes back.
func TestServerFlightMatchesRFC8448(t *testing.T) {
	tr := trace(t)

	ee, err := ParseEncryptedExtensions(body(tr.EncryptedExtensions))
	if err != nil {
		t.Fatal(err)
	}
	var types []uint16
	for _, e := range ee.Extensions {
		types = append(types, e.Type)
	}
	if want := []uint16{ExtSupportedGroups, ExtRecordSizeLimit, ExtServerName}; !equalU16(types, want) {
		t.Errorf("extensions %v, want %v", types, want)
	}
	if m, err := ee.Message(); err != nil || !bytes.Equal(m.Raw, tr.EncryptedExtensions) {
		t.Errorf("EncryptedExtensions did not round trip: %v", err)
	}

	cert, err := ParseCertificate(body(tr.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Context) != 0 || len(cert.Chain) != 1 || len(cert.Chain[0].DER) != 432 || len(cert.Chain[0].Extensions) != 0 {
		t.Errorf("certificate: context %d, %d entries, %d bytes", len(cert.Context), len(cert.Chain), len(cert.Chain[0].DER))
	}
	if m, err := cert.Message(); err != nil || !bytes.Equal(m.Raw, tr.Certificate) {
		t.Errorf("Certificate did not round trip: %v", err)
	}

	cv, err := ParseCertificateVerify(body(tr.CertificateVerify))
	if err != nil {
		t.Fatal(err)
	}
	if cv.Scheme != 0x0804 || len(cv.Signature) != 128 {
		t.Errorf("CertificateVerify: scheme %#04x, %d signature bytes", cv.Scheme, len(cv.Signature))
	}
	if m, err := cv.Message(); err != nil || !bytes.Equal(m.Raw, tr.CertificateVerify) {
		t.Errorf("CertificateVerify did not round trip: %v", err)
	}

	if m := FinishedMessage(body(tr.ServerFinished)); !bytes.Equal(m.Raw, tr.ServerFinished) || m.Type != record.Finished {
		t.Error("Finished did not round trip")
	}
}

func equalU16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isAlert(err error, want record.AlertDescription) bool {
	var re *record.Error
	return errors.As(err, &re) && re.Alert == want
}

func TestEncryptedExtensionsALPN(t *testing.T) {
	ee := &EncryptedExtensions{Extensions: []Extension{SelectedALPNExtension("http/1.1")}}
	m, err := ee.Message()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseEncryptedExtensions(m.Body)
	if err != nil || got.ALPN != "http/1.1" {
		t.Fatalf("%v %+v", err, got)
	}

	// The server must name exactly one protocol.
	two := &EncryptedExtensions{Extensions: []Extension{ALPNExtension("h2", "http/1.1")}}
	b, _ := two.Marshal()
	if _, err := ParseEncryptedExtensions(b); !isAlert(err, record.IllegalParameter) {
		t.Errorf("two selected protocols: %v", err)
	}
	empty := &EncryptedExtensions{Extensions: []Extension{ALPNExtension("")}}
	b, _ = empty.Marshal()
	if _, err := ParseEncryptedExtensions(b); !isAlert(err, record.IllegalParameter) {
		t.Errorf("an empty protocol name: %v", err)
	}
}

func TestEncryptedExtensionsRejectBadInput(t *testing.T) {
	dup := &EncryptedExtensions{Extensions: []Extension{EmptyExtension(ExtServerName), EmptyExtension(ExtServerName)}}
	b, _ := dup.Marshal()
	if _, err := ParseEncryptedExtensions(b); !isAlert(err, record.IllegalParameter) {
		t.Errorf("duplicate extension: %v", err)
	}
	good, _ := (&EncryptedExtensions{Extensions: []Extension{SupportedGroupsExtension(29)}}).Marshal()
	for n := 0; n < len(good); n++ {
		if _, err := ParseEncryptedExtensions(good[:n]); !isAlert(err, record.DecodeError) {
			t.Errorf("truncated to %d bytes: %v", n, err)
		}
	}
	if _, err := ParseEncryptedExtensions(append(append([]byte(nil), good...), 0)); !isAlert(err, record.DecodeError) {
		t.Error("trailing byte accepted")
	}
	long := &EncryptedExtensions{Extensions: []Extension{{Type: 99, Data: make([]byte, 70000)}}}
	if _, err := long.Marshal(); err == nil {
		t.Error("an extension too long for its length was encoded")
	}
}

func TestCertificateChainAndExtensions(t *testing.T) {
	c := &Certificate{Context: []byte{1, 2, 3}, Chain: []CertificateEntry{
		{DER: []byte("leaf"), Extensions: []Extension{{Type: ExtStatusRequest, Data: []byte{1, 0, 0, 0}}}},
		{DER: []byte("intermediate")},
	}}
	m, err := c.Message()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCertificate(m.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Context, c.Context) || len(got.Chain) != 2 || string(got.Chain[0].DER) != "leaf" || string(got.Chain[1].DER) != "intermediate" {
		t.Fatalf("%+v", got)
	}
	if len(got.Chain[0].Extensions) != 1 || got.Chain[0].Extensions[0].Type != ExtStatusRequest {
		t.Errorf("extensions: %+v", got.Chain[0].Extensions)
	}

	// An empty chain is what a client with no certificate sends.
	empty, _ := (&Certificate{}).Marshal()
	if got, err := ParseCertificate(empty); err != nil || len(got.Chain) != 0 {
		t.Errorf("empty chain: %v %+v", err, got)
	}
}

func TestCertificateRejectsBadInput(t *testing.T) {
	good, _ := (&Certificate{Chain: []CertificateEntry{{DER: []byte("abc")}}}).Marshal()
	for n := 0; n < len(good); n++ {
		if _, err := ParseCertificate(good[:n]); !isAlert(err, record.DecodeError) {
			t.Errorf("truncated to %d bytes: %v", n, err)
		}
	}
	if _, err := ParseCertificate(append(append([]byte(nil), good...), 0)); !isAlert(err, record.DecodeError) {
		t.Error("trailing byte accepted")
	}
	// A certificate of zero bytes.
	zero := []byte{0, 0, 0, 5, 0, 0, 0, 0, 0}
	if _, err := ParseCertificate(zero); !isAlert(err, record.DecodeError) {
		t.Errorf("empty certificate: %v", err)
	}
	// An inner length that runs past the list.
	over := []byte{0, 0, 0, 6, 0, 0, 9, 'a', 'b', 'c'}
	if _, err := ParseCertificate(over); !isAlert(err, record.DecodeError) {
		t.Errorf("certificate longer than the list: %v", err)
	}
	dupExt := &Certificate{Chain: []CertificateEntry{{DER: []byte("a"), Extensions: []Extension{EmptyExtension(5), EmptyExtension(5)}}}}
	b, _ := dupExt.Marshal()
	if _, err := ParseCertificate(b); !isAlert(err, record.IllegalParameter) {
		t.Errorf("duplicate certificate extension: %v", err)
	}
	if _, err := (&Certificate{Chain: []CertificateEntry{{}}}).Marshal(); err == nil {
		t.Error("an empty certificate was encoded")
	}
	if _, err := (&Certificate{Context: make([]byte, 256)}).Marshal(); err == nil {
		t.Error("a 256-byte context was encoded")
	}
}

func TestCertificateVerifyRejectsBadInput(t *testing.T) {
	good, _ := (&CertificateVerify{Scheme: 0x0403, Signature: []byte{1, 2, 3}}).Marshal()
	for n := 0; n < len(good); n++ {
		if _, err := ParseCertificateVerify(good[:n]); !isAlert(err, record.DecodeError) {
			t.Errorf("truncated to %d bytes: %v", n, err)
		}
	}
	if _, err := ParseCertificateVerify(append(append([]byte(nil), good...), 0)); !isAlert(err, record.DecodeError) {
		t.Error("trailing byte accepted")
	}
	got, err := ParseCertificateVerify(good)
	if err != nil || got.Scheme != 0x0403 || !bytes.Equal(got.Signature, []byte{1, 2, 3}) {
		t.Errorf("%v %+v", err, got)
	}
}

func FuzzServerFlightParsers(f *testing.F) {
	tr, _ := rfc8448.Load()
	f.Add([]byte(tr.EncryptedExtensions[4:]))
	f.Add([]byte(tr.Certificate[4:]))
	f.Add([]byte(tr.CertificateVerify[4:]))
	f.Fuzz(func(t *testing.T, b []byte) {
		if ee, err := ParseEncryptedExtensions(b); err == nil {
			if again, err := ee.Marshal(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("EncryptedExtensions did not round trip: %v", err)
			}
		}
		if c, err := ParseCertificate(b); err == nil {
			if again, err := c.Marshal(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("Certificate did not round trip: %v", err)
			}
		}
		if cv, err := ParseCertificateVerify(b); err == nil {
			if again, err := cv.Marshal(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("CertificateVerify did not round trip: %v", err)
			}
		}
	})
}

func TestCertificateRequest(t *testing.T) {
	cr := &CertificateRequest{Extensions: []Extension{
		SignatureAlgorithmsExtension(0x0403, 0x0804),
		CertificateAuthoritiesExtension([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, []byte{0x30, 0x00}),
	}}
	m, err := cr.Message()
	if err != nil || m.Type != record.CertificateRequest {
		t.Fatal(err)
	}
	got, err := ParseCertificateRequest(m.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !equalU16(got.SignatureAlgorithms, []uint16{0x0403, 0x0804}) || len(got.CertificateAuthorities) != 2 || len(got.Context) != 0 {
		t.Errorf("%+v", got)
	}
	if again, err := got.Marshal(); err != nil || !bytes.Equal(again, m.Body) {
		t.Error("did not round trip")
	}

	if _, err := ParseCertificateRequest(mustMarshalCR(t, &CertificateRequest{})); !isAlert(err, record.MissingExtension) {
		t.Errorf("no signature_algorithms: %v", err)
	}
	if _, err := ParseCertificateRequest(mustMarshalCR(t, &CertificateRequest{Extensions: []Extension{SignatureAlgorithmsExtension(1), SignatureAlgorithmsExtension(2)}})); !isAlert(err, record.IllegalParameter) {
		t.Errorf("duplicate: %v", err)
	}
	for name, ext := range map[string]Extension{
		"an empty algorithm list": SignatureAlgorithmsExtension(),
		"an odd-sized list":       {Type: ExtSignatureAlgorithms, Data: []byte{0, 3, 4, 3, 5}},
		"an empty authority list": {Type: ExtCertificateAuthorities, Data: []byte{0, 0}},
		"an empty authority name": {Type: ExtCertificateAuthorities, Data: []byte{0, 2, 0, 0}},
	} {
		exts := []Extension{SignatureAlgorithmsExtension(0x0403), ext}
		if ext.Type == ExtSignatureAlgorithms {
			exts = []Extension{ext}
		}
		if _, err := ParseCertificateRequest(mustMarshalCR(t, &CertificateRequest{Extensions: exts})); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	good := mustMarshalCR(t, cr)
	for n := 0; n < len(good); n++ {
		if _, err := ParseCertificateRequest(good[:n]); err == nil {
			t.Errorf("truncated to %d bytes was accepted", n)
		}
	}
	if _, err := ParseCertificateRequest(append(append([]byte(nil), good...), 0)); !isAlert(err, record.DecodeError) {
		t.Error("trailing byte accepted")
	}
}

func mustMarshalCR(t *testing.T, cr *CertificateRequest) []byte {
	t.Helper()
	b, err := cr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func FuzzParseCertificateRequest(f *testing.F) {
	cr := &CertificateRequest{Extensions: []Extension{SignatureAlgorithmsExtension(0x0403, 0x0804), CertificateAuthoritiesExtension([]byte{0x30, 0x00})}}
	b, _ := cr.Marshal()
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if cr, err := ParseCertificateRequest(b); err == nil {
			if again, err := cr.Marshal(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("did not round trip: %v", err)
			}
		}
	})
}

func TestNewSessionTicketOfRFC8448(t *testing.T) {
	tr := trace(t)
	nst, err := ParseNewSessionTicket(body(tr.NewSessionTicket))
	if err != nil {
		t.Fatal(err)
	}
	if nst.Lifetime != 30 || nst.AgeAdd != 0xfad6aac5 || !bytes.Equal(nst.Nonce, []byte{0, 0}) || len(nst.Ticket) != 178 || nst.MaxEarlyData != 1024 {
		t.Errorf("%+v", nst)
	}
	if m, err := nst.Message(); err != nil || !bytes.Equal(m.Raw, tr.NewSessionTicket) {
		t.Errorf("did not round trip: %v", err)
	}
}

func TestNewSessionTicketRejectsBadInput(t *testing.T) {
	good, err := (&NewSessionTicket{Lifetime: 60, AgeAdd: 7, Nonce: []byte{1, 2}, Ticket: []byte("ticket"), Extensions: []Extension{{Type: ExtEarlyData, Data: []byte{0, 0, 1, 0}}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := ParseNewSessionTicket(good[:n]); !isAlert(err, record.DecodeError) {
			t.Errorf("truncated to %d bytes: %v", n, err)
		}
	}
	if _, err := ParseNewSessionTicket(append(append([]byte(nil), good...), 0)); !isAlert(err, record.DecodeError) {
		t.Error("trailing byte accepted")
	}
	if _, err := ParseNewSessionTicket([]byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0}); !isAlert(err, record.DecodeError) {
		t.Errorf("an empty ticket: %v", err)
	}
	dup, _ := (&NewSessionTicket{Ticket: []byte("t"), Extensions: []Extension{EmptyExtension(ExtStatusRequest), EmptyExtension(ExtStatusRequest)}}).Marshal()
	if _, err := ParseNewSessionTicket(dup); !isAlert(err, record.IllegalParameter) {
		t.Errorf("a duplicate extension: %v", err)
	}
	bad, _ := (&NewSessionTicket{Ticket: []byte("t"), Extensions: []Extension{{Type: ExtEarlyData, Data: []byte{1}}}}).Marshal()
	if _, err := ParseNewSessionTicket(bad); !isAlert(err, record.DecodeError) {
		t.Errorf("a short early_data: %v", err)
	}
	if _, err := (&NewSessionTicket{Ticket: nil}).Marshal(); err == nil {
		t.Error("an empty ticket was encoded")
	}
	if _, err := (&NewSessionTicket{Ticket: []byte("t"), Nonce: make([]byte, 256)}).Marshal(); err == nil {
		t.Error("a 256-byte nonce was encoded")
	}
}

func FuzzParseNewSessionTicket(f *testing.F) {
	tr, _ := rfc8448.Load()
	f.Add([]byte(tr.NewSessionTicket[4:]))
	f.Fuzz(func(t *testing.T, b []byte) {
		if nst, err := ParseNewSessionTicket(b); err == nil {
			if again, err := nst.Marshal(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("did not round trip: %v", err)
			}
		}
	})
}

// The resumed ClientHello of RFC 8448: the identity is the first handshake's
// ticket, the binder is what the key schedule computes, and cutting the binder
// list off gives the prefix the binder covers.
func TestResumedClientHelloOfRFC8448(t *testing.T) {
	first := trace(t)
	second, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ParseClientHello(body(second.ClientHello))
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.PSKIdentities) != 1 || len(ch.PSKBinders) != 1 || len(ch.PSKBinders[0]) != 32 || len(ch.PSKModes) != 1 || ch.PSKModes[0] != 1 {
		t.Fatalf("identities %d, binders %d, modes %v", len(ch.PSKIdentities), len(ch.PSKBinders), ch.PSKModes)
	}
	nst, _ := ParseNewSessionTicket(body(first.NewSessionTicket))
	if !bytes.Equal(ch.PSKIdentities[0].Identity, nst.Ticket) {
		t.Error("the identity is not the ticket of the first handshake")
	}
	// The age the client reports is the age plus the ticket's age_add.
	if ch.PSKIdentities[0].ObfuscatedAge-nst.AgeAdd != 6 {
		t.Errorf("the reported age is %d ms", ch.PSKIdentities[0].ObfuscatedAge-nst.AgeAdd)
	}
	if got := TruncateAtBinders(second.ClientHello, ch.PSKBinders); !bytes.Equal(got, second.ClientHelloPrefix) {
		t.Errorf("the truncated hello is %d bytes, want %d", len(got), len(second.ClientHelloPrefix))
	}
	if again, err := ch.Marshal(); err != nil || !bytes.Equal(again, body(second.ClientHello)) {
		t.Errorf("the hello did not round trip: %v", err)
	}
	// Built the other way: an extension with the same identities and binders is
	// the extension in the hello.
	e := PreSharedKeyExtension(ch.PSKIdentities, ch.PSKBinders)
	if d, ok := ch.Extension(ExtPreSharedKey); !ok || !bytes.Equal(d, e.Data) {
		t.Error("PreSharedKeyExtension does not build what the hello carries")
	}
	if BindersLength(ch.PSKBinders) != 2+1+32 {
		t.Errorf("binder list length %d", BindersLength(ch.PSKBinders))
	}
}
