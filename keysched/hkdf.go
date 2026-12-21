// Package keysched is the TLS 1.3 key schedule (RFC 8446, section 7): HKDF,
// the labels that bind each secret to its purpose, the transcript hash, the
// chain of secrets from the key exchange to the traffic keys, and the key log
// that lets Wireshark decrypt a capture.
package keysched

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"hash"
)

// Extract is HKDF-Extract (RFC 5869): HMAC with the salt as the key, over the
// input keying material. It turns input that may be uneven, such as a
// Diffie-Hellman secret, into a pseudorandom key. An empty salt means a
// string of zeros as long as the hash output.
func Extract(h func() hash.Hash, salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, h().Size())
	}
	m := hmac.New(h, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// Expand is HKDF-Expand: it stretches a pseudorandom key into length bytes,
// each block the HMAC of the one before, the info string and a counter.
func Expand(h func() hash.Hash, prk, info []byte, length int) ([]byte, error) {
	hashLen := h().Size()
	if len(prk) < hashLen {
		return nil, fmt.Errorf("keysched: key of %d bytes, HKDF needs at least %d", len(prk), hashLen)
	}
	if length < 0 || length > 255*hashLen {
		return nil, fmt.Errorf("keysched: cannot expand to %d bytes, the most is %d", length, 255*hashLen)
	}
	out := make([]byte, 0, length+hashLen)
	var block []byte
	for counter := 1; len(out) < length; counter++ {
		m := hmac.New(h, prk)
		m.Write(block)
		m.Write(info)
		m.Write([]byte{byte(counter)})
		block = m.Sum(nil)
		out = append(out, block...)
	}
	return out[:length], nil
}

// hkdfLabel is the info string of HKDF-Expand-Label (RFC 8446, section 7.1):
// the output length, the label with "tls13 " in front, and a context.
func hkdfLabel(length int, label string, context []byte) ([]byte, error) {
	full := "tls13 " + label
	switch {
	case length < 0 || length > 0xffff:
		return nil, errors.New("keysched: label length out of range")
	case len(label) == 0 || len(full) > 255:
		return nil, fmt.Errorf("keysched: label %q must be 1 to 249 bytes", label)
	case len(context) > 255:
		return nil, errors.New("keysched: context over 255 bytes")
	}
	b := make([]byte, 0, 4+len(full)+len(context))
	b = append(b, byte(length>>8), byte(length))
	b = append(b, byte(len(full)))
	b = append(b, full...)
	b = append(b, byte(len(context)))
	b = append(b, context...)
	return b, nil
}

// ExpandLabel is HKDF-Expand-Label. The label names what the output is for, so
// two secrets made from the same key for different purposes never match.
func ExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	info, err := hkdfLabel(length, label, context)
	if err != nil {
		return nil, err
	}
	return Expand(h, secret, info, length)
}
