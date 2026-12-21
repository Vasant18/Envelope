package handshake

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/Vasant18/Envelope/record"
)

// HelloRetryRequestRandom is SHA-256("HelloRetryRequest"). A server that
// needs the client to send a different key share answers with a ServerHello
// carrying this value as its random.
var HelloRetryRequestRandom = sha256.Sum256([]byte("HelloRetryRequest"))

// The last eight bytes of a ServerHello random, when a server that could do
// TLS 1.3 negotiates a lower version. A TLS 1.3 client that sees one knows a
// middlebox forced the downgrade.
var (
	downgradeTLS12 = []byte("DOWNGRD\x01")
	downgradeTLS11 = []byte("DOWNGRD\x00")
)

// ServerHello is a decoded ServerHello or HelloRetryRequest (RFC 8446,
// section 4.1.3). As with ClientHello, Marshal encodes from the first
// group of fields, and the views after Extensions are decoded from them.
type ServerHello struct {
	LegacyVersion     uint16
	Random            [32]byte
	SessionID         []byte // an echo of the client's
	CipherSuite       uint16
	CompressionMethod uint8

	NoExtensions bool
	Extensions   []Extension

	SelectedVersion  uint16    // supported_versions
	KeyShare         *KeyShare // key_share in a ServerHello
	SelectedGroup    uint16    // key_share in a HelloRetryRequest: the group only
	SelectedIdentity *uint16   // pre_shared_key
	Cookie           []byte    // cookie, in a HelloRetryRequest
}

// IsHelloRetryRequest reports whether the random is the fixed HelloRetryRequest value.
func (sh *ServerHello) IsHelloRetryRequest() bool {
	return sh.Random == HelloRetryRequestRandom
}

// DowngradeSentinel reports the version a server downgraded to, if the random
// ends in a downgrade marker: TLS 1.2, or TLS 1.1 and below (reported as 1.1).
func (sh *ServerHello) DowngradeSentinel() (version uint16, ok bool) {
	tail := sh.Random[24:]
	switch {
	case bytes.Equal(tail, downgradeTLS12):
		return VersionTLS12, true
	case bytes.Equal(tail, downgradeTLS11):
		return VersionTLS11, true
	}
	return 0, false
}

func (sh *ServerHello) Has(t uint16) bool {
	for _, e := range sh.Extensions {
		if e.Type == t {
			return true
		}
	}
	return false
}

// Marshal encodes the message body.
func (sh *ServerHello) Marshal() ([]byte, error) {
	if len(sh.SessionID) > 32 {
		return nil, fmt.Errorf("handshake: session id of %d bytes, at most 32", len(sh.SessionID))
	}
	w := &builder{}
	w.u16(sh.LegacyVersion)
	w.raw(sh.Random[:])
	w.vec8(func() { w.raw(sh.SessionID) })
	w.u16(sh.CipherSuite)
	w.u8(sh.CompressionMethod)
	if !sh.NoExtensions {
		w.vec16(func() {
			for _, e := range sh.Extensions {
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

// Message wraps the encoded body as a handshake message.
func (sh *ServerHello) Message() (record.Message, error) {
	body, err := sh.Marshal()
	if err != nil {
		return record.Message{}, err
	}
	m := record.Message{Type: record.ServerHello, Body: body}
	m.Raw = m.Marshal()
	return m, nil
}

// ParseServerHello decodes a ServerHello body. Faults are *record.Error as in
// ParseClientHello. The result does not alias body.
func ParseServerHello(body []byte) (*ServerHello, error) {
	r := &reader{b: append([]byte(nil), body...)}
	sh := &ServerHello{}

	var ok bool
	if sh.LegacyVersion, ok = r.u16(); !ok {
		return nil, decodeError("ServerHello ends before the version")
	}
	random, ok := r.take(32)
	if !ok {
		return nil, decodeError("ServerHello ends inside the random")
	}
	copy(sh.Random[:], random)
	if sh.SessionID, ok = r.vec8(); !ok {
		return nil, decodeError("ServerHello ends inside the session id")
	}
	if len(sh.SessionID) > 32 {
		return nil, decodeError("session id of %d bytes, at most 32", len(sh.SessionID))
	}
	if sh.CipherSuite, ok = r.u16(); !ok {
		return nil, decodeError("ServerHello ends before the cipher suite")
	}
	if sh.CompressionMethod, ok = r.u8(); !ok {
		return nil, decodeError("ServerHello ends before the compression method")
	}

	if r.len() == 0 {
		sh.NoExtensions = true
		return sh, nil
	}
	block, ok := r.vec16()
	if !ok {
		return nil, decodeError("ServerHello ends inside the extensions")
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
		sh.Extensions = append(sh.Extensions, Extension{Type: t, Data: data})
	}
	for _, e := range sh.Extensions {
		if err := sh.decodeExtension(e); err != nil {
			var re *record.Error
			if errors.As(err, &re) {
				return nil, &record.Error{Alert: re.Alert, Reason: ExtensionName(e.Type) + ": " + re.Reason}
			}
			return nil, err
		}
	}
	return sh, nil
}

func (sh *ServerHello) decodeExtension(e Extension) error {
	switch e.Type {
	case ExtSupportedVersions:
		if len(e.Data) != 2 {
			return decodeError("selected version of %d bytes, want 2", len(e.Data))
		}
		sh.SelectedVersion = uint16(e.Data[0])<<8 | uint16(e.Data[1])
	case ExtKeyShare:
		r := &reader{b: e.Data}
		group, ok := r.u16()
		if !ok {
			return decodeError("no group")
		}
		if sh.IsHelloRetryRequest() {
			if r.len() != 0 {
				return decodeError("%d bytes after the selected group", r.len())
			}
			sh.SelectedGroup = group
			return nil
		}
		key, ok := r.vec16()
		if !ok || r.len() != 0 || len(key) == 0 {
			return decodeError("malformed key exchange for %s", GroupName(group))
		}
		sh.KeyShare = &KeyShare{Group: group, Data: key}
	case ExtPreSharedKey:
		if len(e.Data) != 2 {
			return decodeError("selected identity of %d bytes, want 2", len(e.Data))
		}
		id := uint16(e.Data[0])<<8 | uint16(e.Data[1])
		sh.SelectedIdentity = &id
	case ExtCookie:
		c, err := parseCookie(e.Data)
		if err != nil {
			return err
		}
		sh.Cookie = c
	}
	return nil
}

// Encoders for the extensions a server sends.

// SelectedVersionExtension is supported_versions as a server sends it: one version.
func SelectedVersionExtension(v uint16) Extension {
	return ext(ExtSupportedVersions, func(w *builder) { w.u16(v) })
}

// ServerKeyShareExtension is key_share in a ServerHello: the server's one share.
func ServerKeyShareExtension(group uint16, key []byte) Extension {
	return ext(ExtKeyShare, func(w *builder) {
		w.u16(group)
		w.vec16(func() { w.raw(key) })
	})
}

// RetryKeyShareExtension is key_share in a HelloRetryRequest: the group the
// server wants a share for.
func RetryKeyShareExtension(group uint16) Extension {
	return ext(ExtKeyShare, func(w *builder) { w.u16(group) })
}

func SelectedIdentityExtension(i uint16) Extension {
	return ext(ExtPreSharedKey, func(w *builder) { w.u16(i) })
}
