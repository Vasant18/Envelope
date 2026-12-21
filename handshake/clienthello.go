package handshake

import (
	"errors"
	"fmt"

	"github.com/Vasant18/Envelope/record"
)

// Extension is one extension as it appeared on the wire.
type Extension struct {
	Type uint16
	Data []byte

	err error // set by an encoder whose value did not fit
}

type KeyShare struct {
	Group uint16
	Data  []byte
}

type PSKIdentity struct {
	Identity      []byte
	ObfuscatedAge uint32
}

// ClientHello is a decoded ClientHello (RFC 8446, section 4.1.2). The first
// group of fields is the message as sent, and Marshal rebuilds the bytes
// from it. The fields after Extensions are views decoded from the extension
// list; they are zero when the extension is absent, and Has tells absent from
// empty.
type ClientHello struct {
	LegacyVersion      uint16
	Random             [32]byte
	SessionID          []byte
	CipherSuites       []uint16
	CompressionMethods []byte

	// NoExtensions is set when the message ends after the compression
	// methods, as a TLS 1.2 client without extensions sends it.
	NoExtensions bool
	Extensions   []Extension

	ServerName              string
	SupportedVersions       []uint16
	SupportedGroups         []uint16
	SignatureAlgorithms     []uint16
	SignatureAlgorithmsCert []uint16
	ECPointFormats          []uint8
	ALPN                    [][]byte
	KeyShares               []KeyShare
	PSKModes                []uint8
	PSKIdentities           []PSKIdentity
	PSKBinders              [][]byte
	CompressCertificate     []uint16
	Cookie                  []byte
	RecordSizeLimit         uint16
	PaddingLen              int
}

// Has reports whether the extension of that type was sent.
func (ch *ClientHello) Has(t uint16) bool {
	_, ok := ch.Extension(t)
	return ok
}

// Extension returns the data of the extension of that type.
func (ch *ClientHello) Extension(t uint16) ([]byte, bool) {
	for _, e := range ch.Extensions {
		if e.Type == t {
			return e.Data, true
		}
	}
	return nil, false
}

// Message wraps the encoded body as a handshake message.
func (ch *ClientHello) Message() (record.Message, error) {
	body, err := ch.Marshal()
	if err != nil {
		return record.Message{}, err
	}
	m := record.Message{Type: record.ClientHello, Body: body}
	m.Raw = m.Marshal()
	return m, nil
}

// Marshal encodes the message body from the fields before the decoded views.
func (ch *ClientHello) Marshal() ([]byte, error) {
	if len(ch.SessionID) > 32 {
		return nil, fmt.Errorf("handshake: session id of %d bytes, at most 32", len(ch.SessionID))
	}
	if len(ch.CipherSuites) == 0 {
		return nil, errors.New("handshake: a ClientHello needs at least one cipher suite")
	}
	if len(ch.CompressionMethods) == 0 {
		return nil, errors.New("handshake: a ClientHello needs at least one compression method")
	}
	w := &builder{}
	w.u16(ch.LegacyVersion)
	w.raw(ch.Random[:])
	w.vec8(func() { w.raw(ch.SessionID) })
	w.vec16(func() {
		for _, c := range ch.CipherSuites {
			w.u16(c)
		}
	})
	w.vec8(func() { w.raw(ch.CompressionMethods) })
	if !ch.NoExtensions {
		w.vec16(func() {
			for _, e := range ch.Extensions {
				if e.err != nil {
					w.fail("%s: %v", ExtensionName(e.Type), e.err)
				}
				w.u16(e.Type)
				w.vec16(func() { w.raw(e.Data) })
			}
		})
	}
	if w.err != nil {
		return nil, w.err
	}
	return w.b, nil
}

// ParseClientHello decodes a ClientHello body. A malformed message gives a
// *record.Error with decode_error; a well-formed one that breaks a rule of
// the RFC (a repeated extension, pre_shared_key not last, a repeated key
// share group) gives illegal_parameter. The result does not alias body.
func ParseClientHello(body []byte) (*ClientHello, error) {
	r := &reader{b: append([]byte(nil), body...)}
	ch := &ClientHello{}

	var ok bool
	if ch.LegacyVersion, ok = r.u16(); !ok {
		return nil, decodeError("ClientHello ends before the version")
	}
	random, ok := r.take(32)
	if !ok {
		return nil, decodeError("ClientHello ends inside the random")
	}
	copy(ch.Random[:], random)

	if ch.SessionID, ok = r.vec8(); !ok {
		return nil, decodeError("ClientHello ends inside the session id")
	}
	if len(ch.SessionID) > 32 {
		return nil, decodeError("session id of %d bytes, at most 32", len(ch.SessionID))
	}

	suites, ok := r.vec16()
	if !ok {
		return nil, decodeError("ClientHello ends inside the cipher suites")
	}
	if len(suites) == 0 || len(suites)%2 != 0 {
		return nil, decodeError("cipher suite list of %d bytes", len(suites))
	}
	for i := 0; i < len(suites); i += 2 {
		ch.CipherSuites = append(ch.CipherSuites, uint16(suites[i])<<8|uint16(suites[i+1]))
	}

	if ch.CompressionMethods, ok = r.vec8(); !ok {
		return nil, decodeError("ClientHello ends inside the compression methods")
	}
	if len(ch.CompressionMethods) == 0 {
		return nil, decodeError("no compression methods")
	}

	if r.len() == 0 {
		ch.NoExtensions = true
		return ch, nil
	}
	block, ok := r.vec16()
	if !ok {
		return nil, decodeError("ClientHello ends inside the extensions")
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
		ch.Extensions = append(ch.Extensions, Extension{Type: t, Data: data})
	}
	if seen[ExtPreSharedKey] && ch.Extensions[len(ch.Extensions)-1].Type != ExtPreSharedKey {
		return nil, illegalParameter("pre_shared_key is not the last extension")
	}

	for _, e := range ch.Extensions {
		if err := ch.decodeExtension(e); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

func (ch *ClientHello) decodeExtension(e Extension) error {
	var err error
	switch e.Type {
	case ExtServerName:
		ch.ServerName, err = parseServerName(e.Data)
	case ExtSupportedVersions:
		ch.SupportedVersions, err = parseVersions(e.Data)
	case ExtSupportedGroups:
		ch.SupportedGroups, err = parseUint16List(e.Data)
	case ExtSignatureAlgorithms:
		ch.SignatureAlgorithms, err = parseUint16List(e.Data)
	case ExtSignatureAlgorithmsCert:
		ch.SignatureAlgorithmsCert, err = parseUint16List(e.Data)
	case ExtECPointFormats:
		ch.ECPointFormats, err = parseUint8List(e.Data)
	case ExtPSKKeyExchangeModes:
		ch.PSKModes, err = parseUint8List(e.Data)
	case ExtALPN:
		ch.ALPN, err = parseALPN(e.Data)
	case ExtKeyShare:
		ch.KeyShares, err = parseKeyShares(e.Data)
	case ExtPreSharedKey:
		ch.PSKIdentities, ch.PSKBinders, err = parsePSK(e.Data)
	case ExtCompressCertificate:
		ch.CompressCertificate, err = parseCompressCertificate(e.Data)
	case ExtCookie:
		ch.Cookie, err = parseCookie(e.Data)
	case ExtRecordSizeLimit:
		if len(e.Data) != 2 {
			err = decodeError("record_size_limit of %d bytes, want 2", len(e.Data))
		} else {
			ch.RecordSizeLimit = uint16(e.Data[0])<<8 | uint16(e.Data[1])
		}
	case ExtEarlyData:
		if len(e.Data) != 0 {
			err = decodeError("early_data carries %d bytes in a ClientHello, want none", len(e.Data))
		}
	case ExtPadding:
		ch.PaddingLen = len(e.Data)
	}
	if err != nil {
		var re *record.Error
		if errors.As(err, &re) {
			return &record.Error{Alert: re.Alert, Reason: ExtensionName(e.Type) + ": " + re.Reason}
		}
		return err
	}
	return nil
}

func parseServerName(data []byte) (string, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 || len(list) == 0 {
		return "", decodeError("malformed server name list")
	}
	var host string
	var gotHost bool
	lr := &reader{b: list}
	for lr.len() > 0 {
		typ, ok := lr.u8()
		if !ok {
			return "", decodeError("server name list ends inside a name type")
		}
		name, ok := lr.vec16()
		if !ok {
			return "", decodeError("server name list ends inside a name")
		}
		if typ != 0 {
			continue
		}
		if gotHost {
			return "", illegalParameter("two host names")
		}
		gotHost = true
		if len(name) == 0 {
			return "", illegalParameter("empty host name")
		}
		// A name goes straight to a terminal or a log: only visible ASCII.
		for _, c := range name {
			if c < 0x21 || c > 0x7e {
				return "", illegalParameter("host name has the byte %#02x", c)
			}
		}
		if name[len(name)-1] == '.' {
			return "", illegalParameter("host name ends in a dot")
		}
		host = string(name)
	}
	return host, nil
}

func parseVersions(data []byte) ([]uint16, error) {
	r := &reader{b: data}
	list, ok := r.vec8()
	if !ok || r.len() != 0 || len(list) < 2 || len(list)%2 != 0 {
		return nil, decodeError("malformed version list")
	}
	return uint16s(list), nil
}

func parseUint16List(data []byte) ([]uint16, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 || len(list) < 2 || len(list)%2 != 0 {
		return nil, decodeError("malformed list")
	}
	return uint16s(list), nil
}

func parseCompressCertificate(data []byte) ([]uint16, error) {
	r := &reader{b: data}
	list, ok := r.vec8()
	if !ok || r.len() != 0 || len(list) < 2 || len(list)%2 != 0 {
		return nil, decodeError("malformed algorithm list")
	}
	return uint16s(list), nil
}

func uint16s(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		out = append(out, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return out
}

func parseUint8List(data []byte) ([]uint8, error) {
	r := &reader{b: data}
	list, ok := r.vec8()
	if !ok || r.len() != 0 || len(list) == 0 {
		return nil, decodeError("malformed list")
	}
	return append([]uint8(nil), list...), nil
}

func parseALPN(data []byte) ([][]byte, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 || len(list) < 2 {
		return nil, decodeError("malformed protocol list")
	}
	var out [][]byte
	lr := &reader{b: list}
	for lr.len() > 0 {
		p, ok := lr.vec8()
		if !ok || len(p) == 0 {
			return nil, decodeError("malformed protocol name")
		}
		out = append(out, p)
	}
	return out, nil
}

func parseKeyShares(data []byte) ([]KeyShare, error) {
	r := &reader{b: data}
	list, ok := r.vec16()
	if !ok || r.len() != 0 {
		return nil, decodeError("malformed key share list")
	}
	var out []KeyShare
	seen := map[uint16]bool{}
	lr := &reader{b: list}
	for lr.len() > 0 {
		group, ok := lr.u16()
		if !ok {
			return nil, decodeError("key share list ends inside a group")
		}
		key, ok := lr.vec16()
		if !ok || len(key) == 0 {
			return nil, decodeError("malformed key exchange for %s", GroupName(group))
		}
		if seen[group] {
			return nil, illegalParameter("two key shares for %s", GroupName(group))
		}
		seen[group] = true
		out = append(out, KeyShare{Group: group, Data: key})
	}
	return out, nil
}

func parsePSK(data []byte) ([]PSKIdentity, [][]byte, error) {
	r := &reader{b: data}
	ids, ok := r.vec16()
	if !ok || len(ids) == 0 {
		return nil, nil, decodeError("malformed identity list")
	}
	binders, ok := r.vec16()
	if !ok || r.len() != 0 || len(binders) == 0 {
		return nil, nil, decodeError("malformed binder list")
	}
	var outIDs []PSKIdentity
	ir := &reader{b: ids}
	for ir.len() > 0 {
		id, ok := ir.vec16()
		if !ok || len(id) == 0 {
			return nil, nil, decodeError("malformed identity")
		}
		age, ok := ir.u32()
		if !ok {
			return nil, nil, decodeError("identity ends before its ticket age")
		}
		outIDs = append(outIDs, PSKIdentity{Identity: id, ObfuscatedAge: age})
	}
	var outBinders [][]byte
	br := &reader{b: binders}
	for br.len() > 0 {
		b, ok := br.vec8()
		if !ok || len(b) < 32 {
			return nil, nil, decodeError("malformed binder")
		}
		outBinders = append(outBinders, b)
	}
	if len(outIDs) != len(outBinders) {
		return nil, nil, illegalParameter("%d identities and %d binders", len(outIDs), len(outBinders))
	}
	return outIDs, outBinders, nil
}

func parseCookie(data []byte) ([]byte, error) {
	r := &reader{b: data}
	c, ok := r.vec16()
	if !ok || r.len() != 0 || len(c) == 0 {
		return nil, decodeError("malformed cookie")
	}
	return c, nil
}
