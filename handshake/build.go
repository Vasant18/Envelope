package handshake

// Encoders for the extensions a client sends. They are the inverse of the
// parsers in clienthello.go, and are what a ClientHello is assembled from.

// ext builds an extension. A value too long for its length prefix is
// remembered on the extension and reported when the ClientHello is encoded.
func ext(t uint16, f func(w *builder)) Extension {
	w := &builder{}
	f(w)
	return Extension{Type: t, Data: w.b, err: w.err}
}

func ServerNameExtension(host string) Extension {
	return ext(ExtServerName, func(w *builder) {
		w.vec16(func() {
			w.u8(0)
			w.vec16(func() { w.raw([]byte(host)) })
		})
	})
}

func SupportedVersionsExtension(versions ...uint16) Extension {
	return ext(ExtSupportedVersions, func(w *builder) {
		w.vec8(func() {
			for _, v := range versions {
				w.u16(v)
			}
		})
	})
}

func uint16ListExtension(t uint16, vals []uint16) Extension {
	return ext(t, func(w *builder) {
		w.vec16(func() {
			for _, v := range vals {
				w.u16(v)
			}
		})
	})
}

func SupportedGroupsExtension(groups ...uint16) Extension {
	return uint16ListExtension(ExtSupportedGroups, groups)
}

func SignatureAlgorithmsExtension(schemes ...uint16) Extension {
	return uint16ListExtension(ExtSignatureAlgorithms, schemes)
}

func SignatureAlgorithmsCertExtension(schemes ...uint16) Extension {
	return uint16ListExtension(ExtSignatureAlgorithmsCert, schemes)
}

func ECPointFormatsExtension(formats ...uint8) Extension {
	return ext(ExtECPointFormats, func(w *builder) {
		w.vec8(func() { w.raw(formats) })
	})
}

func PSKModesExtension(modes ...uint8) Extension {
	return ext(ExtPSKKeyExchangeModes, func(w *builder) {
		w.vec8(func() { w.raw(modes) })
	})
}

func ALPNExtension(protocols ...string) Extension {
	return ext(ExtALPN, func(w *builder) {
		w.vec16(func() {
			for _, p := range protocols {
				w.vec8(func() { w.raw([]byte(p)) })
			}
		})
	})
}

func KeyShareExtension(shares ...KeyShare) Extension {
	return ext(ExtKeyShare, func(w *builder) {
		w.vec16(func() {
			for _, s := range shares {
				w.u16(s.Group)
				w.vec16(func() { w.raw(s.Data) })
			}
		})
	})
}

// PaddingExtension is n zero bytes, used to push a ClientHello past a size
// that some old servers mishandle.
func PaddingExtension(n int) Extension {
	return Extension{Type: ExtPadding, Data: make([]byte, n)}
}

func EmptyExtension(t uint16) Extension { return Extension{Type: t} }

// CookieExtension echoes a server's cookie.
func CookieExtension(cookie []byte) Extension {
	return ext(ExtCookie, func(w *builder) {
		w.vec16(func() { w.raw(cookie) })
	})
}
