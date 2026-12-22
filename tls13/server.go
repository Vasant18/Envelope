package tls13

import (
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// ClientAuthMode is whether a server asks for a client certificate.
type ClientAuthMode int

const (
	NoClientCert      ClientAuthMode = iota // do not ask
	RequestClientCert                       // ask; a client may answer with no certificate
	RequireClientCert                       // ask; a client that sends none is refused
)

// ServerConfig is what a server will negotiate, in order of preference.
type ServerConfig struct {
	CipherSuites []uint16 // default: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
	Groups       []uint16 // default: X25519MLKEM768, SecP256r1MLKEM768, x25519, P-256

	// Identity is the certificate chain and key the server presents. A
	// full handshake needs it; Negotiate and ServeKeyExchange do not.
	Identity *certs.Identity

	// ALPN lists the application protocols the server speaks, in order of
	// preference. A client that offers protocols and none of these is
	// refused with no_application_protocol; a client that offers none gets
	// no selection.
	ALPN []string

	// ExtraExtensions are sent in EncryptedExtensions after the ALPN
	// selection, unchanged.
	ExtraExtensions []handshake.Extension

	// SessionTickets turns resumption on: after a handshake the server gives
	// the client a ticket, sealed under TicketKeys, and accepts it in a later
	// handshake, which then needs no certificate and no signature. TicketKeys
	// is required with it (NewTicketKey makes one); the first key seals new
	// tickets and every key opens old ones.
	SessionTickets bool
	TicketKeys     []TicketKey

	// TicketLifetime is how long a ticket is good for; the default is 24 hours
	// and the most the protocol allows is 7 days.
	TicketLifetime time.Duration

	// HandshakeTimeout bounds the handshake: if it has not finished by then,
	// the connection's deadline is set to the past and the handshake fails
	// with a timeout. A deadline the caller set is left alone until then.
	// Zero is no limit.
	HandshakeTimeout time.Duration

	// KeyUpdateAfter replaces the write key after this many records, with a
	// KeyUpdate, instead of waiting for the cipher's limit (about 2^24.5
	// records for AES-GCM, none for ChaCha20-Poly1305). Zero is the limit only.
	KeyUpdateAfter uint64

	// PadBlock pads every protected record to a multiple of this many bytes,
	// as far as the record limit allows; zero is no padding.
	PadBlock int

	// ClientAuth says whether the server asks the client for a certificate
	// (mutual TLS). A server that asks needs ClientRoots to check it against.
	ClientAuth  ClientAuthMode
	ClientRoots []*x509.Certificate

	// Now is the clock client certificates are checked against; the default
	// is time.Now.
	Now func() time.Time

	// KeyLog, if set, receives the traffic secrets of each connection, in
	// the format Wireshark reads.
	KeyLog *keysched.KeyLog

	// ticketOpen, in tests, stands in for opening a ticket: a recorded
	// handshake carries tickets this server did not seal.
	ticketOpen func(ticket []byte) (*sessionState, bool)

	// Rand is the source of the server random and of the key exchange
	// private key; the default is crypto/rand. Tests use a fixed one to
	// replay a recorded handshake.
	Rand io.Reader
}

func (c *ServerConfig) withDefaults() *ServerConfig {
	out := *c
	if len(out.CipherSuites) == 0 {
		out.CipherSuites = []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256}
	}
	if len(out.Groups) == 0 {
		out.Groups = []uint16{handshake.GroupX25519MLKEM768, handshake.GroupSecp256r1MLKEM768, handshake.GroupX25519, handshake.GroupSecp256r1}
	}
	return &out
}

// Negotiated is the server's side of the first flight: its ServerHello and
// the secret both ends now share.
type Negotiated struct {
	Hello        *handshake.ServerHello
	Suite        uint16
	Group        uint16
	ALPN         string      // the selected application protocol, if any
	Signature    uint16      // the signature scheme for CertificateVerify; zero without an identity
	Resumption   *Resumption // set when the client's ticket was accepted
	ClientShare  []byte
	ServerShare  []byte
	SharedSecret []byte
}

// Negotiate chooses the version, cipher suite and group for a ClientHello,
// generates the server's key share, and builds the ServerHello. The faults it
// returns are *record.Error carrying the alert to send, or
// *RetryRequiredError.
//
// The group is the server's most preferred one for which the client sent a
// key share, which saves a round trip over honouring the server's order
// strictly.
func Negotiate(ch *handshake.ClientHello, cfg *ServerConfig) (*Negotiated, error) {
	cfg = cfg.withDefaults()
	for _, g := range cfg.Groups {
		if !Supports(g) {
			return nil, fmt.Errorf("tls13: group %s is configured but not implemented", handshake.GroupName(g))
		}
	}
	for _, id := range cfg.CipherSuites {
		if _, ok := keysched.SuiteByID(id); !ok {
			return nil, fmt.Errorf("tls13: cipher suite %#04x is configured but not implemented", id)
		}
	}

	if !ch.Has(handshake.ExtSupportedVersions) {
		return nil, &record.Error{Alert: record.ProtocolVersion, Reason: "no supported_versions: the client offers TLS 1.2 or older"}
	}
	if !contains(ch.SupportedVersions, handshake.VersionTLS13) {
		return nil, &record.Error{Alert: record.ProtocolVersion, Reason: "the client does not offer TLS 1.3"}
	}
	if len(ch.CompressionMethods) != 1 || ch.CompressionMethods[0] != 0 {
		return nil, &record.Error{Alert: record.IllegalParameter, Reason: "legacy_compression_methods is not exactly null"}
	}

	suite, ok := pick(cfg.CipherSuites, ch.CipherSuites)
	if !ok {
		return nil, &record.Error{Alert: record.HandshakeFailure, Reason: "no cipher suite in common"}
	}

	if !ch.Has(handshake.ExtSupportedGroups) || !ch.Has(handshake.ExtKeyShare) {
		return nil, &record.Error{Alert: record.MissingExtension, Reason: "supported_groups and key_share are both required"}
	}
	byGroup := map[uint16][]byte{}
	for _, ks := range ch.KeyShares {
		if !contains(ch.SupportedGroups, ks.Group) {
			return nil, &record.Error{Alert: record.IllegalParameter, Reason: fmt.Sprintf("key share for %s, which supported_groups does not list", handshake.GroupName(ks.Group))}
		}
		byGroup[ks.Group] = ks.Data
	}

	var group uint16
	var clientShare []byte
	for _, g := range cfg.Groups {
		if share, ok := byGroup[g]; ok {
			group, clientShare = g, share
			break
		}
	}
	if clientShare == nil {
		for _, g := range cfg.Groups {
			if contains(ch.SupportedGroups, g) {
				return nil, &RetryRequiredError{Group: g, Suite: suite}
			}
		}
		return nil, &record.Error{Alert: record.HandshakeFailure, Reason: "no key exchange group in common"}
	}

	alpn, err := selectALPN(cfg.ALPN, ch.ALPN)
	if err != nil {
		return nil, err
	}
	var sigScheme uint16
	if cfg.Identity != nil {
		if !ch.Has(handshake.ExtSignatureAlgorithms) {
			return nil, &record.Error{Alert: record.MissingExtension, Reason: "signature_algorithms is required to authenticate the server"}
		}
		if sigScheme, err = ChooseSignatureScheme(cfg.Identity.Key.Public(), ch.SignatureAlgorithms); err != nil {
			return nil, &record.Error{Alert: record.HandshakeFailure, Reason: err.Error()}
		}
	}

	random := cfg.Rand
	if random == nil {
		random = rand.Reader
	}
	var serverRandom [32]byte
	if _, err := io.ReadFull(random, serverRandom[:]); err != nil {
		return nil, err
	}
	serverShare, secret, err := newServerShare(group, clientShare, random)
	if err != nil {
		return nil, err
	}

	hello := &handshake.ServerHello{
		LegacyVersion: handshake.VersionTLS12,
		SessionID:     append([]byte(nil), ch.SessionID...),
		CipherSuite:   suite,
		Extensions: []handshake.Extension{
			handshake.ServerKeyShareExtension(group, serverShare),
			handshake.SelectedVersionExtension(handshake.VersionTLS13),
		},
	}
	hello.Random = serverRandom
	// Parsing the encoded message fills in the decoded views, and proves the
	// encoder and parser agree on what was built.
	body, err := hello.Marshal()
	if err != nil {
		return nil, err
	}
	parsed, err := handshake.ParseServerHello(body)
	if err != nil {
		return nil, err
	}
	return &Negotiated{
		Hello:        parsed,
		Suite:        suite,
		Group:        group,
		ALPN:         alpn,
		Signature:    sigScheme,
		ClientShare:  clientShare,
		ServerShare:  serverShare,
		SharedSecret: secret,
	}, nil
}

// selectALPN picks the first of the server's protocols the client offered. A
// client that offered none, or a server that speaks none, selects nothing.
func selectALPN(server []string, offered [][]byte) (string, error) {
	if len(server) == 0 || len(offered) == 0 {
		return "", nil
	}
	for _, p := range server {
		for _, o := range offered {
			if string(o) == p {
				return p, nil
			}
		}
	}
	return "", &record.Error{Alert: record.NoApplicationProtocol, Reason: "the client offers no application protocol this server speaks"}
}

// Resumption is a client's ticket that the server accepted.
type Resumption struct {
	Index    int // which of the client's identities
	state    *sessionState
	verified []*x509.Certificate // the client certificates of the session, verified again
}

func (c *ServerConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *ServerConfig) ticketLifetime() time.Duration {
	l := c.TicketLifetime
	if l <= 0 {
		l = 24 * time.Hour
	}
	return min(l, MaxTicketLifetime)
}

func (c *ServerConfig) openTicket(ticket []byte) (*sessionState, bool) {
	if c.ticketOpen != nil {
		return c.ticketOpen(ticket)
	}
	return openTicket(c.TicketKeys, ticket)
}

// pick returns the first of the server's preferences the client also offered.
func pick(preferred, offered []uint16) (uint16, bool) {
	for _, p := range preferred {
		if contains(offered, p) {
			return p, true
		}
	}
	return 0, false
}
