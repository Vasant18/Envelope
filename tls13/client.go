package tls13

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// ClientConfig is what a client offers.
type ClientConfig struct {
	ServerName   string
	ALPN         []string
	CipherSuites []uint16 // default: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
	Groups       []uint16 // default: X25519MLKEM768, x25519; key shares are sent for the first Shares of them
	Shares       int      // how many of the leading Groups get a key share; default: 2 if the first is a hybrid, else 1

	// KeyLog, if set, receives the traffic secrets, in the format Wireshark
	// reads.
	KeyLog *keysched.KeyLog

	// Roots are the certificates the client trusts. A handshake needs them
	// unless InsecureSkipVerify is set.
	Roots []*x509.Certificate

	// InsecureSkipVerify skips the chain and name checks. The signature and
	// the Finished are still checked, so the server still proves it holds the
	// key of the certificate it sent, but nothing says whose that is.
	InsecureSkipVerify bool

	// Identity is the certificate and key sent if the server asks for one.
	Identity *certs.Identity

	// SessionCache turns resumption on: the client keeps the tickets servers
	// give it and offers one when it connects to the same name again, which
	// makes the handshake shorter (no certificate, no signature to check).
	SessionCache SessionCache

	// HandshakeTimeout and KeyUpdateAfter are as in ServerConfig.
	HandshakeTimeout time.Duration
	KeyUpdateAfter   uint64

	// Now is the clock the certificates are checked against; the default is
	// time.Now.
	Now func() time.Time

	// preset is a client already built, with the hello it will send; tests
	// use it to replay a recorded handshake.
	preset *Client
}

// Client is a client part-way through the first flight: it holds the
// private key behind the key share it sent.
type Client struct {
	// Hello is the ClientHello to send.
	Hello *handshake.ClientHello

	suites []uint16
	raw    []byte // the ClientHello message as sent
	log    *keysched.KeyLog

	// The groups a key share was sent for, and for each the function that
	// turns the server's share into the shared secret.
	sent   []uint16
	finish map[uint16]func(serverShare []byte) ([]byte, error)

	// The session offered, if any, and the age reported with it; a retry offers
	// it again with a new binder.
	session      *Session
	sessionChain []*x509.Certificate // its certificates, verified again for this connection
	pskAge       uint32

	// After a HelloRetryRequest: the first ClientHello and the request, as
	// sent and received, which the transcript starts from, and the suite the
	// request chose, which the ServerHello must keep.
	retried  bool
	firstRaw []byte
	hrrRaw   []byte
	hrrSuite uint16
}

// signatureAlgorithms is what this client offers to verify, in order.
var signatureAlgorithms = []uint16{ECDSAP256SHA256, ECDSAP384SHA384, ECDSAP521SHA512, Ed25519Scheme, RSAPSSSHA256, RSAPSSSHA384, RSAPSSSHA512}

// NewClient builds a ClientHello with a fresh key share.
func NewClient(cfg ClientConfig) (*Client, error) {
	suites := cfg.CipherSuites
	if len(suites) == 0 {
		suites = []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256}
	}
	groups := cfg.Groups
	if len(groups) == 0 {
		groups = []uint16{handshake.GroupX25519MLKEM768, handshake.GroupX25519}
	}
	for _, g := range groups {
		if !Supports(g) {
			return nil, fmt.Errorf("tls13: group %s is not implemented", handshake.GroupName(g))
		}
	}
	shares := cfg.Shares
	if shares <= 0 {
		shares = 1
		if IsHybrid(groups[0]) && len(groups) > 1 {
			shares = 2
		}
	}
	shares = min(shares, len(groups))
	var sent []uint16
	var keyShares []handshake.KeyShare
	finish := map[uint16]func([]byte) ([]byte, error){}
	for _, g := range groups[:shares] {
		share, fin, err := newClientShare(g, nil)
		if err != nil {
			return nil, err
		}
		sent = append(sent, g)
		keyShares = append(keyShares, handshake.KeyShare{Group: g, Data: share})
		finish[g] = fin
	}

	ch := &handshake.ClientHello{
		LegacyVersion:      handshake.VersionTLS12,
		SessionID:          make([]byte, 32),
		CipherSuites:       suites,
		CompressionMethods: []byte{0},
	}
	if _, err := rand.Read(ch.Random[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(ch.SessionID); err != nil {
		return nil, err
	}
	// An address is not a host name: server_name carries names only.
	if cfg.ServerName != "" && net.ParseIP(cfg.ServerName) == nil {
		ch.Extensions = append(ch.Extensions, handshake.ServerNameExtension(cfg.ServerName))
	}
	ch.Extensions = append(ch.Extensions,
		handshake.SupportedVersionsExtension(handshake.VersionTLS13),
		handshake.SupportedGroupsExtension(groups...),
		handshake.SignatureAlgorithmsExtension(signatureAlgorithms...),
	)
	if len(cfg.ALPN) > 0 {
		ch.Extensions = append(ch.Extensions, handshake.ALPNExtension(cfg.ALPN...))
	}
	ch.Extensions = append(ch.Extensions, handshake.KeyShareExtension(keyShares...))

	// Resumption: say tickets are welcome, and offer one if there is one. The
	// pre_shared_key extension must come last, since its binders cover
	// everything before them.
	var session *Session
	var sessionChain []*x509.Certificate
	var age uint32
	now := time.Now()
	if cfg.Now != nil {
		now = cfg.Now()
	}
	if cfg.SessionCache != nil {
		ch.Extensions = append(ch.Extensions, handshake.PSKModesExtension(pskDHEKE))
		if cfg.ServerName != "" {
			if sess := cfg.SessionCache.Get(cfg.ServerName); sess != nil && !sess.expired(now) && contains(suites, sess.Suite) {
				// The session's certificates are checked again against this
				// config's roots and the time now: a cache shared with a client
				// that did not verify, or kept past a certificate's life, must not
				// make a connection to a server this config would not trust.
				if chain, ok := sess.trusted(&cfg, now); ok {
					session, sessionChain = sess, chain
					age = uint32(now.Sub(sess.Created)/time.Millisecond) + sess.AgeAdd
				}
			}
		}
	}
	body, err := withBinder(ch, session, age, nil)
	if err != nil {
		return nil, err
	}
	hello, err := handshake.ParseClientHello(body)
	if err != nil {
		return nil, err
	}
	msg, err := hello.Message()
	if err != nil {
		return nil, err
	}
	return &Client{Hello: hello, suites: suites, sent: sent, finish: finish, raw: msg.Raw, log: cfg.KeyLog, session: session, sessionChain: sessionChain, pskAge: age}, nil
}

// KeyExchange is what the client learns from a ServerHello it accepts.
type KeyExchange struct {
	Suite        uint16
	Group        uint16
	ClientShare  []byte
	ServerShare  []byte
	SharedSecret []byte
	Keys         *HandshakeKeys
	Resumed      bool // the server accepted the ticket the client offered
}

func fault(alert record.AlertDescription, format string, args ...any) error {
	return &record.Error{Alert: alert, Reason: fmt.Sprintf(format, args...)}
}

// ProcessServerHello makes the checks RFC 8446 requires of a client on a
// ServerHello and, if they pass, computes the shared secret. Every fault is a
// *record.Error with the alert to send.
func (c *Client) ProcessServerHello(sh *handshake.ServerHello) (*KeyExchange, error) {
	if sh.IsHelloRetryRequest() {
		if c.retried {
			return nil, fault(record.UnexpectedMessage, "a second HelloRetryRequest")
		}
		return nil, &RetryRequiredError{Group: sh.SelectedGroup, Suite: sh.CipherSuite}
	}
	if c.retried && sh.CipherSuite != c.hrrSuite {
		return nil, fault(record.IllegalParameter, "the cipher suite changed from %#04x to %#04x after the HelloRetryRequest", c.hrrSuite, sh.CipherSuite)
	}

	// Without supported_versions the server chose TLS 1.2 or older, which this
	// client does not offer. A downgrade marker says it was pushed there.
	if !sh.Has(handshake.ExtSupportedVersions) {
		if v, ok := sh.DowngradeSentinel(); ok {
			return nil, fault(record.IllegalParameter, "the ServerHello random carries a downgrade marker for %s", handshake.VersionName(v))
		}
		return nil, fault(record.ProtocolVersion, "the server chose a version below TLS 1.3")
	}
	if sh.SelectedVersion != handshake.VersionTLS13 {
		return nil, fault(record.IllegalParameter, "the server selected %s, which was not offered", handshake.VersionName(sh.SelectedVersion))
	}
	if sh.LegacyVersion != handshake.VersionTLS12 {
		return nil, fault(record.IllegalParameter, "legacy_version %s, want 0x0303", handshake.VersionName(sh.LegacyVersion))
	}
	if string(sh.SessionID) != string(c.Hello.SessionID) {
		return nil, fault(record.IllegalParameter, "the session id is not an echo of the one sent")
	}
	if sh.CompressionMethod != 0 {
		return nil, fault(record.IllegalParameter, "compression method %d selected", sh.CompressionMethod)
	}
	if !contains(c.suites, sh.CipherSuite) {
		return nil, fault(record.IllegalParameter, "cipher suite %#04x was not offered", sh.CipherSuite)
	}

	// A ServerHello may only answer extensions the client sent. This client
	// offers no pre-shared key, and only these two answer in a ServerHello.
	for _, e := range sh.Extensions {
		switch e.Type {
		case handshake.ExtSupportedVersions, handshake.ExtKeyShare:
		case handshake.ExtPreSharedKey:
			if !c.Hello.Has(handshake.ExtPreSharedKey) {
				return nil, fault(record.UnsupportedExtension, "the server selected a pre-shared key that was not offered")
			}
		default:
			return nil, fault(record.UnsupportedExtension, "the server sent %s, which was not offered", handshake.ExtensionName(e.Type))
		}
	}
	if sh.KeyShare == nil {
		return nil, fault(record.MissingExtension, "no key_share in the ServerHello")
	}
	finish, ok := c.finish[sh.KeyShare.Group]
	if !ok {
		return nil, fault(record.IllegalParameter, "key share for %s, but shares were sent only for %s", handshake.GroupName(sh.KeyShare.Group), groupNames(c.sent))
	}
	secret, err := finish(sh.KeyShare.Data)
	if err != nil {
		return nil, err
	}
	// The transcript hashes the ServerHello as sent. Encoding what was parsed
	// gives the same bytes: every captured ServerHello re-encodes to itself.
	msg, err := sh.Message()
	if err != nil {
		return nil, err
	}
	suite, ok := keysched.SuiteByID(sh.CipherSuite)
	if !ok {
		return nil, fmt.Errorf("tls13: cipher suite %#04x has no key schedule", sh.CipherSuite)
	}

	// A server that accepts the ticket names it; one that does not goes on
	// with a full handshake, and the PSK plays no part.
	var psk []byte
	if sh.SelectedIdentity != nil {
		if *sh.SelectedIdentity != 0 {
			return nil, fault(record.IllegalParameter, "the server selected identity %d of 1", *sh.SelectedIdentity)
		}
		if c.session == nil {
			return nil, fault(record.IllegalParameter, "the server selected a pre-shared key and none was offered")
		}
		offered, ok := keysched.SuiteByID(c.session.Suite)
		if !ok || offered.HashLen() != suite.HashLen() {
			return nil, fault(record.IllegalParameter, "the cipher suite does not use the hash of the PSK")
		}
		psk = c.session.PSK
	}
	tx := keysched.NewTranscript(suite)
	if c.retried {
		tx.Add(c.firstRaw)
		tx.ReplaceWithMessageHash()
		tx.Add(c.hrrRaw)
	}
	tx.Add(c.raw)
	keys, err := deriveHandshakeKeysFrom(suite, psk, secret, tx, msg.Raw)
	if err != nil {
		return nil, err
	}
	if err := logHandshakeKeys(c.log, c.Hello.Random[:], keys); err != nil {
		return nil, err
	}
	return &KeyExchange{
		Suite:        sh.CipherSuite,
		Group:        sh.KeyShare.Group,
		ClientShare:  c.shareFor(sh.KeyShare.Group),
		ServerShare:  sh.KeyShare.Data,
		SharedSecret: secret,
		Keys:         keys,
		Resumed:      psk != nil,
	}, nil
}

// Retry answers a HelloRetryRequest (RFC 8446, section 4.1.4). It checks the
// request and returns the client to carry on with, whose Hello is the second
// ClientHello to send: the same hello with a key share for the group the
// server asked for in place of the first, and the server's cookie, if it sent
// one, echoed back.
func (c *Client) Retry(hrr *handshake.ServerHello) (*Client, error) {
	if c.retried {
		return nil, fault(record.UnexpectedMessage, "a second HelloRetryRequest")
	}
	if !hrr.IsHelloRetryRequest() {
		return nil, errors.New("tls13: Retry needs a HelloRetryRequest")
	}
	if !hrr.Has(handshake.ExtSupportedVersions) || hrr.SelectedVersion != handshake.VersionTLS13 {
		return nil, fault(record.IllegalParameter, "the HelloRetryRequest does not select TLS 1.3")
	}
	if hrr.LegacyVersion != handshake.VersionTLS12 || hrr.CompressionMethod != 0 {
		return nil, fault(record.IllegalParameter, "a HelloRetryRequest with legacy_version %s and compression %d", handshake.VersionName(hrr.LegacyVersion), hrr.CompressionMethod)
	}
	if string(hrr.SessionID) != string(c.Hello.SessionID) {
		return nil, fault(record.IllegalParameter, "the session id in the HelloRetryRequest is not an echo of the one sent")
	}
	if !contains(c.suites, hrr.CipherSuite) {
		return nil, fault(record.IllegalParameter, "cipher suite %#04x was not offered", hrr.CipherSuite)
	}
	for _, e := range hrr.Extensions {
		switch e.Type {
		case handshake.ExtSupportedVersions, handshake.ExtKeyShare, handshake.ExtCookie:
		default:
			return nil, fault(record.UnsupportedExtension, "the HelloRetryRequest carries %s, which was not offered", handshake.ExtensionName(e.Type))
		}
	}

	// With a new group the second hello carries one share, for it; with only
	// a cookie the shares stay as they were.
	sent, finish, keyShares := c.sent, c.finish, c.Hello.KeyShares
	if hrr.Has(handshake.ExtKeyShare) {
		g := hrr.SelectedGroup
		if !contains(c.Hello.SupportedGroups, g) || !Supports(g) {
			return nil, fault(record.IllegalParameter, "the server asks for %s, which was not offered", handshake.GroupName(g))
		}
		if contains(c.sent, g) {
			return nil, fault(record.IllegalParameter, "the server asks for %s, which the first ClientHello already carried", handshake.GroupName(g))
		}
		share, fin, err := newClientShare(g, nil)
		if err != nil {
			return nil, err
		}
		sent, finish = []uint16{g}, map[uint16]func([]byte) ([]byte, error){g: fin}
		keyShares = []handshake.KeyShare{{Group: g, Data: share}}
	} else if len(hrr.Cookie) == 0 {
		return nil, fault(record.IllegalParameter, "a HelloRetryRequest that changes nothing")
	}

	// The second hello: the same, with the new share and the cookie.
	second := *c.Hello
	second.Extensions = nil
	for _, e := range c.Hello.Extensions {
		switch e.Type {
		case handshake.ExtPreSharedKey:
			// Offered again below, with a binder over the new transcript.
		case handshake.ExtKeyShare:
			second.Extensions = append(second.Extensions, handshake.KeyShareExtension(keyShares...))
		default:
			second.Extensions = append(second.Extensions, e)
		}
	}
	if len(hrr.Cookie) > 0 {
		second.Extensions = append(second.Extensions, handshake.CookieExtension(hrr.Cookie))
	}
	hrrMsg, err := hrr.Message()
	if err != nil {
		return nil, err
	}

	// The PSK is offered again if its hash is the one the request chose; the
	// binder covers the transcript as it now stands: the first hello replaced
	// by its hash, the request, and this hello up to its binders.
	session := c.session
	if session != nil {
		if offered, ok := keysched.SuiteByID(session.Suite); !ok || !contains(c.suites, hrr.CipherSuite) || offered.HashLen() != hashLenOf(hrr.CipherSuite) {
			session = nil
		}
	}
	var prefix *keysched.Transcript
	if session != nil {
		suite, _ := keysched.SuiteByID(hrr.CipherSuite)
		prefix = keysched.NewTranscript(suite)
		prefix.Add(c.raw)
		prefix.ReplaceWithMessageHash()
		prefix.Add(hrrMsg.Raw)
	}
	body, err := withBinder(&second, session, c.pskAge, prefix)
	if err != nil {
		return nil, err
	}
	hello, err := handshake.ParseClientHello(body)
	if err != nil {
		return nil, err
	}
	msg, err := hello.Message()
	if err != nil {
		return nil, err
	}
	return &Client{
		Hello: hello, suites: c.suites, sent: sent, finish: finish, raw: msg.Raw, log: c.log,
		session: session, sessionChain: c.sessionChain, pskAge: c.pskAge,
		retried: true, firstRaw: c.raw, hrrRaw: hrrMsg.Raw, hrrSuite: hrr.CipherSuite,
	}, nil
}

// shareFor returns the client's share that was sent for a group.
func (c *Client) shareFor(group uint16) []byte {
	for _, ks := range c.Hello.KeyShares {
		if ks.Group == group {
			return ks.Data
		}
	}
	return nil
}

func groupNames(groups []uint16) string {
	var names []string
	for _, g := range groups {
		names = append(names, handshake.GroupName(g))
	}
	return strings.Join(names, ", ")
}

func hashLenOf(suiteID uint16) int {
	s, ok := keysched.SuiteByID(suiteID)
	if !ok {
		return 0
	}
	return s.HashLen()
}

// withBinder marshals a ClientHello, offering a session if there is one: the
// pre_shared_key extension goes last with zeros for its binder, the binder is
// computed over the message up to it, and the real value is written in its
// place. prefix is the transcript that comes before the hello, after a
// HelloRetryRequest, or nil.
func withBinder(ch *handshake.ClientHello, session *Session, age uint32, prefix *keysched.Transcript) ([]byte, error) {
	if session == nil {
		return ch.Marshal()
	}
	suite, ok := keysched.SuiteByID(session.Suite)
	if !ok {
		return nil, fmt.Errorf("tls13: cipher suite %#04x has no key schedule", session.Suite)
	}
	zero := [][]byte{make([]byte, suite.HashLen())}
	withPSK := *ch
	withPSK.Extensions = append(append([]handshake.Extension(nil), ch.Extensions...),
		handshake.PreSharedKeyExtension([]handshake.PSKIdentity{{Identity: session.Ticket, ObfuscatedAge: age}}, zero))
	body, err := withPSK.Marshal()
	if err != nil {
		return nil, err
	}
	raw := record.Message{Type: record.ClientHello, Body: body}.Marshal()
	bk, err := keysched.BinderKey(suite, session.PSK)
	if err != nil {
		return nil, err
	}
	var tx *keysched.Transcript
	if prefix != nil {
		tx = prefix.Clone()
	} else {
		tx = keysched.NewTranscript(suite)
	}
	tx.Add(handshake.TruncateAtBinders(raw, zero))
	binder, err := keysched.Binder(suite, bk, tx.Sum())
	if err != nil {
		return nil, err
	}
	copy(body[len(body)-len(binder):], binder)
	return body, nil
}
