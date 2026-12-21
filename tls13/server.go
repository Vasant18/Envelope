package tls13

import (
	"crypto/rand"
	"fmt"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// ServerConfig is what a server will negotiate, in order of preference.
type ServerConfig struct {
	CipherSuites []uint16 // default: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
	Groups       []uint16 // default: x25519, P-256

	// KeyLog, if set, receives the handshake traffic secrets of each
	// connection, in the format Wireshark reads.
	KeyLog *keysched.KeyLog
}

func (c *ServerConfig) withDefaults() *ServerConfig {
	out := *c
	if len(out.CipherSuites) == 0 {
		out.CipherSuites = []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256}
	}
	if len(out.Groups) == 0 {
		out.Groups = []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}
	}
	return &out
}

// Negotiated is the server's side of the first flight: its ServerHello and
// the secret both ends now share.
type Negotiated struct {
	Hello        *handshake.ServerHello
	Suite        uint16
	Group        uint16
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
				return nil, &RetryRequiredError{Group: g}
			}
		}
		return nil, &record.Error{Alert: record.HandshakeFailure, Reason: "no key exchange group in common"}
	}

	priv, err := generate(group)
	if err != nil {
		return nil, err
	}
	secret, err := agree(group, priv, clientShare)
	if err != nil {
		return nil, err
	}

	hello := &handshake.ServerHello{
		LegacyVersion: handshake.VersionTLS12,
		SessionID:     append([]byte(nil), ch.SessionID...),
		CipherSuite:   suite,
		Extensions: []handshake.Extension{
			handshake.SelectedVersionExtension(handshake.VersionTLS13),
			handshake.ServerKeyShareExtension(group, priv.PublicKey().Bytes()),
		},
	}
	if _, err := rand.Read(hello.Random[:]); err != nil {
		return nil, err
	}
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
		ClientShare:  clientShare,
		ServerShare:  priv.PublicKey().Bytes(),
		SharedSecret: secret,
	}, nil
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
