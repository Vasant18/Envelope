package handshake

import (
	"fmt"

	"github.com/Vasant18/Envelope/record"
)

// The messages after the ServerHello: EncryptedExtensions, Certificate,
// CertificateVerify and Finished (RFC 8446, sections 4.3.1, 4.4.2, 4.4.3 and
// 4.4.4). Each has a Marshal for the body, a Message for the framed message
// and a Parse for the body; faults are *record.Error as elsewhere.

func message(t record.HandshakeType, body []byte, err error) (record.Message, error) {
	if err != nil {
		return record.Message{}, err
	}
	m := record.Message{Type: t, Body: body}
	m.Raw = m.Marshal()
	return m, nil
}

// EncryptedExtensions carries the server's answers to the ClientHello
// extensions that are not needed to set up keys.
type EncryptedExtensions struct {
	Extensions []Extension

	ALPN string // application_layer_protocol_negotiation: the selected protocol
}

func (ee *EncryptedExtensions) Marshal() ([]byte, error) {
	w := &builder{}
	w.vec16(func() {
		for _, e := range ee.Extensions {
			if e.err != nil {
				w.fail("%s: %v", ExtensionName(e.Type), e.err)
			}
			w.u16(e.Type)
			w.vec16(func() { w.raw(e.Data) })
		}
	})
	return w.b, w.err
}

func (ee *EncryptedExtensions) Message() (record.Message, error) {
	body, err := ee.Marshal()
	return message(record.EncryptedExtensions, body, err)
}

func ParseEncryptedExtensions(body []byte) (*EncryptedExtensions, error) {
	r := &reader{b: append([]byte(nil), body...)}
	block, ok := r.vec16()
	if !ok {
		return nil, decodeError("EncryptedExtensions ends inside the extensions")
	}
	if r.len() != 0 {
		return nil, decodeError("%d bytes after the extensions", r.len())
	}
	ee := &EncryptedExtensions{}
	seen := map[uint16]bool{}
	er := &reader{b: block}
	for er.len() > 0 {
		t, ok := er.u16()
		if !ok {
			return nil, decodeError("extension list ends inside an extension type")
		}
		data, ok := er.vec16()
		if !ok {
			return nil, decodeError("%s: extension ends before its data does", ExtensionName(t))
		}
		if seen[t] {
			return nil, illegalParameter("%s sent twice", ExtensionName(t))
		}
		seen[t] = true
		ee.Extensions = append(ee.Extensions, Extension{Type: t, Data: data})
		if t == ExtALPN {
			p, err := parseSelectedALPN(data)
			if err != nil {
				return nil, err
			}
			ee.ALPN = p
		}
	}
	return ee, nil
}

// SelectedALPNExtension is the server's answer: exactly one protocol name.
func SelectedALPNExtension(protocol string) Extension { return ALPNExtension(protocol) }

func parseSelectedALPN(data []byte) (string, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 {
		return "", decodeError("application_layer_protocol_negotiation is malformed")
	}
	lr := &reader{b: list}
	name, ok := lr.vec8()
	if !ok || lr.len() != 0 || len(name) == 0 {
		return "", illegalParameter("the server must select exactly one protocol")
	}
	return string(name), nil
}

// CertificateEntry is one certificate of a chain, as DER, with the
// extensions that go with it (OCSP responses and the like).
type CertificateEntry struct {
	DER        []byte
	Extensions []Extension
}

// Certificate is the server's chain, leaf first.
type Certificate struct {
	Context []byte // certificate_request_context: empty from a server
	Chain   []CertificateEntry
}

func (c *Certificate) Marshal() ([]byte, error) {
	w := &builder{}
	if len(c.Context) > 0xff {
		return nil, fmt.Errorf("handshake: certificate request context of %d bytes, at most 255", len(c.Context))
	}
	w.vec8(func() { w.raw(c.Context) })
	at := len(w.b)
	w.b = append(w.b, 0, 0, 0)
	for _, e := range c.Chain {
		if len(e.DER) == 0 || len(e.DER) > 1<<24-1 {
			return nil, fmt.Errorf("handshake: certificate of %d bytes", len(e.DER))
		}
		n := len(e.DER)
		w.b = append(w.b, byte(n>>16), byte(n>>8), byte(n))
		w.raw(e.DER)
		w.vec16(func() {
			for _, x := range e.Extensions {
				if x.err != nil {
					w.fail("%s: %v", ExtensionName(x.Type), x.err)
				}
				w.u16(x.Type)
				w.vec16(func() { w.raw(x.Data) })
			}
		})
	}
	total := len(w.b) - at - 3
	if total > 1<<24-1 {
		return nil, fmt.Errorf("handshake: certificate list of %d bytes", total)
	}
	w.b[at], w.b[at+1], w.b[at+2] = byte(total>>16), byte(total>>8), byte(total)
	return w.b, w.err
}

func (c *Certificate) Message() (record.Message, error) {
	body, err := c.Marshal()
	return message(record.Certificate, body, err)
}

func (r *reader) u24() (int, bool) {
	b, ok := r.take(3)
	if !ok {
		return 0, false
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), true
}

func (r *reader) vec24() ([]byte, bool) {
	n, ok := r.u24()
	if !ok {
		return nil, false
	}
	return r.take(n)
}

func ParseCertificate(body []byte) (*Certificate, error) {
	r := &reader{b: append([]byte(nil), body...)}
	c := &Certificate{}
	var ok bool
	if c.Context, ok = r.vec8(); !ok {
		return nil, decodeError("Certificate ends inside the request context")
	}
	list, ok := r.vec24()
	if !ok {
		return nil, decodeError("Certificate ends inside the certificate list")
	}
	if r.len() != 0 {
		return nil, decodeError("%d bytes after the certificate list", r.len())
	}
	lr := &reader{b: list}
	for lr.len() > 0 {
		der, ok := lr.vec24()
		if !ok {
			return nil, decodeError("certificate list ends inside a certificate")
		}
		if len(der) == 0 {
			return nil, decodeError("a certificate of 0 bytes")
		}
		block, ok := lr.vec16()
		if !ok {
			return nil, decodeError("certificate list ends inside a certificate's extensions")
		}
		entry := CertificateEntry{DER: der}
		seen := map[uint16]bool{}
		er := &reader{b: block}
		for er.len() > 0 {
			t, ok := er.u16()
			if !ok {
				return nil, decodeError("certificate extensions end inside an extension type")
			}
			data, ok := er.vec16()
			if !ok {
				return nil, decodeError("%s: extension ends before its data does", ExtensionName(t))
			}
			if seen[t] {
				return nil, illegalParameter("%s sent twice for one certificate", ExtensionName(t))
			}
			seen[t] = true
			entry.Extensions = append(entry.Extensions, Extension{Type: t, Data: data})
		}
		c.Chain = append(c.Chain, entry)
	}
	return c, nil
}

// CertificateVerify is a signature over the transcript so far, made with the
// key of the certificate just sent.
type CertificateVerify struct {
	Scheme    uint16
	Signature []byte
}

func (cv *CertificateVerify) Marshal() ([]byte, error) {
	w := &builder{}
	w.u16(cv.Scheme)
	w.vec16(func() { w.raw(cv.Signature) })
	return w.b, w.err
}

func (cv *CertificateVerify) Message() (record.Message, error) {
	body, err := cv.Marshal()
	return message(record.CertificateVerify, body, err)
}

func ParseCertificateVerify(body []byte) (*CertificateVerify, error) {
	r := &reader{b: append([]byte(nil), body...)}
	cv := &CertificateVerify{}
	var ok bool
	if cv.Scheme, ok = r.u16(); !ok {
		return nil, decodeError("CertificateVerify ends before the signature scheme")
	}
	if cv.Signature, ok = r.vec16(); !ok {
		return nil, decodeError("CertificateVerify ends inside the signature")
	}
	if r.len() != 0 {
		return nil, decodeError("%d bytes after the signature", r.len())
	}
	return cv, nil
}

// FinishedMessage frames verify_data, a MAC over the transcript, as a Finished.
func FinishedMessage(verifyData []byte) record.Message {
	m := record.Message{Type: record.Finished, Body: append([]byte(nil), verifyData...)}
	m.Raw = m.Marshal()
	return m
}

// CertificateRequest is a server asking the client to authenticate with a
// certificate (RFC 8446, section 4.3.2).
type CertificateRequest struct {
	Context    []byte // echoed in the client's Certificate; empty during the handshake
	Extensions []Extension

	SignatureAlgorithms    []uint16 // required: what the server can verify
	CertificateAuthorities [][]byte // optional: DER distinguished names the server accepts
}

// CertificateAuthoritiesExtension lists the distinguished names of the
// authorities a server accepts, each as DER.
func CertificateAuthoritiesExtension(names ...[]byte) Extension {
	return ext(ExtCertificateAuthorities, func(w *builder) {
		w.vec16(func() {
			for _, n := range names {
				w.vec16(func() { w.raw(n) })
			}
		})
	})
}

func (cr *CertificateRequest) Marshal() ([]byte, error) {
	w := &builder{}
	w.vec8(func() { w.raw(cr.Context) })
	w.vec16(func() {
		for _, e := range cr.Extensions {
			if e.err != nil {
				w.fail("%s: %v", ExtensionName(e.Type), e.err)
			}
			w.u16(e.Type)
			w.vec16(func() { w.raw(e.Data) })
		}
	})
	return w.b, w.err
}

func (cr *CertificateRequest) Message() (record.Message, error) {
	body, err := cr.Marshal()
	return message(record.CertificateRequest, body, err)
}

func ParseCertificateRequest(body []byte) (*CertificateRequest, error) {
	r := &reader{b: append([]byte(nil), body...)}
	cr := &CertificateRequest{}
	var ok bool
	if cr.Context, ok = r.vec8(); !ok {
		return nil, decodeError("CertificateRequest ends inside the request context")
	}
	block, ok := r.vec16()
	if !ok {
		return nil, decodeError("CertificateRequest ends inside the extensions")
	}
	if r.len() != 0 {
		return nil, decodeError("%d bytes after the extensions", r.len())
	}
	seen := map[uint16]bool{}
	er := &reader{b: block}
	for er.len() > 0 {
		t, ok := er.u16()
		if !ok {
			return nil, decodeError("extension list ends inside an extension type")
		}
		data, ok := er.vec16()
		if !ok {
			return nil, decodeError("%s: extension ends before its data does", ExtensionName(t))
		}
		if seen[t] {
			return nil, illegalParameter("%s sent twice", ExtensionName(t))
		}
		seen[t] = true
		cr.Extensions = append(cr.Extensions, Extension{Type: t, Data: data})
		switch t {
		case ExtSignatureAlgorithms:
			list, err := parseU16List(data)
			if err != nil {
				return nil, fmt.Errorf("signature_algorithms: %w", err)
			}
			cr.SignatureAlgorithms = list
		case ExtCertificateAuthorities:
			names, err := parseDistinguishedNames(data)
			if err != nil {
				return nil, fmt.Errorf("certificate_authorities: %w", err)
			}
			cr.CertificateAuthorities = names
		}
	}
	if !seen[ExtSignatureAlgorithms] {
		return nil, &record.Error{Alert: record.MissingExtension, Reason: "a CertificateRequest without signature_algorithms"}
	}
	return cr, nil
}

// parseU16List reads a non-empty list of 16-bit values with a 2-byte length.
func parseU16List(data []byte) ([]uint16, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 || len(list) == 0 || len(list)%2 != 0 {
		return nil, decodeError("malformed list")
	}
	out := make([]uint16, 0, len(list)/2)
	for i := 0; i < len(list); i += 2 {
		out = append(out, uint16(list[i])<<8|uint16(list[i+1]))
	}
	return out, nil
}

func parseDistinguishedNames(data []byte) ([][]byte, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 || len(list) == 0 {
		return nil, decodeError("malformed list")
	}
	lr := &reader{b: list}
	var out [][]byte
	for lr.len() > 0 {
		dn, ok := lr.vec16()
		if !ok || len(dn) == 0 {
			return nil, decodeError("malformed distinguished name")
		}
		out = append(out, dn)
	}
	return out, nil
}
