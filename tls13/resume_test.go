package tls13

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// connect makes one connection over TCP, has the server say something so the
// client reads (and so takes the ticket that follows the handshake), and
// closes it. It returns both ends' states and the key logs.
func connect(t *testing.T, scfg *ServerConfig, ccfg *ClientConfig) (cs, ss ConnectionState, clientLog, serverLog string) {
	t.Helper()
	var cl, sl bytes.Buffer
	s2, c2 := *scfg, *ccfg
	s2.KeyLog, c2.KeyLog = newLog(&sl), newLog(&cl)
	client, server, cerr, serr := tcpPair(t, &s2, &c2)
	if cerr != nil || serr != nil {
		t.Fatalf("client %v, server %v", cerr, serr)
	}
	go func() { server.Write([]byte("hello")); server.CloseWrite() }()
	if got, err := io.ReadAll(client); err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	return client.ConnectionState(), server.ConnectionState(), cl.String(), sl.String()
}

func resumptionConfigs(t *testing.T) (*ServerConfig, *ClientConfig, *MemorySessionCache) {
	ca, ids := testPKI(t)
	cache := NewSessionCache()
	return &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}},
		&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, SessionCache: cache}, cache
}

// The second connection resumes the first: no certificate is sent, the
// handshake is shorter, both key logs agree, and each connection leaves a
// ticket for the next.
func TestResumptionForEverySuite(t *testing.T) {
	for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
		t.Run(suiteName(suite), func(t *testing.T) {
			scfg, ccfg, cache := resumptionConfigs(t)
			scfg.CipherSuites, ccfg.CipherSuites = []uint16{suite}, []uint16{suite}

			cs1, ss1, cl1, sl1 := connect(t, scfg, ccfg)
			if cs1.Resumed || ss1.Resumed || cl1 != sl1 || len(cs1.PeerCertificates) == 0 {
				t.Fatalf("the first connection: client %+v\nserver %+v", cs1, ss1)
			}
			if cache.Len("localhost") != 1 {
				t.Fatalf("%d sessions cached after the first connection", cache.Len("localhost"))
			}
			for i := 2; i <= 4; i++ {
				cs, ss, cl, sl := connect(t, scfg, ccfg)
				if !cs.Resumed || !ss.Resumed || cl != sl {
					t.Fatalf("connection %d: client %+v\nserver %+v\nlogs equal %v", i, cs, ss, cl == sl)
				}
				if cs.SignatureScheme != 0 || ss.SignatureScheme != 0 || cs.CipherSuite != suite {
					t.Errorf("a resumed handshake has no signature: %+v", cs)
				}
				// The certificates of the session are still reported.
				if len(cs.PeerCertificates) != 1 || !bytes.Equal(cs.PeerCertificates[0].Raw, cs1.PeerCertificates[0].Raw) || len(cs.VerifiedChain) == 0 {
					t.Errorf("peer certificates after resuming: %v", cs.PeerCertificates)
				}
				if cs.HandshakeBytesIn >= cs1.HandshakeBytesIn || cs.HandshakeBytesOut <= cs1.HandshakeBytesOut {
					t.Errorf("handshake bytes: %d in, %d out when resumed; %d in, %d out when full",
						cs.HandshakeBytesIn, cs.HandshakeBytesOut, cs1.HandshakeBytesIn, cs1.HandshakeBytesOut)
				}
			}
		})
	}
}

// A ticket is used once: the cache hands it out and the connection puts a new
// one back.
func TestATicketIsUsedOnce(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)
	connect(t, scfg, ccfg)
	first := cache.Get("localhost")
	if first == nil {
		t.Fatal("no session")
	}
	if cache.Get("localhost") != nil {
		t.Error("the same session was handed out twice")
	}
	cache.Put("localhost", first)
	connect(t, scfg, ccfg)
	if cache.Len("localhost") != 1 {
		t.Errorf("%d sessions after a resumption, want the fresh one", cache.Len("localhost"))
	}
	if again := cache.Get("localhost"); again == nil || bytes.Equal(again.Ticket, first.Ticket) {
		t.Error("the cache holds the ticket that was already spent")
	}
}

// Whatever makes the server unwilling, the client is not told: the handshake
// is a full one and works.
func TestAServerThatWillNotResumeDoesAFullHandshake(t *testing.T) {
	type tweak func(scfg *ServerConfig)
	cases := map[string]tweak{
		"a ticket past its lifetime": func(s *ServerConfig) { s.Now = func() time.Time { return time.Now().Add(48 * time.Hour) } },
		"a lifetime of one second": func(s *ServerConfig) {
			s.TicketLifetime = time.Second
			s.Now = func() time.Time { return time.Now().Add(2 * time.Second) }
		},
		"keys that were replaced":            func(s *ServerConfig) { s.TicketKeys = []TicketKey{mustTicketKey(t)} },
		"no keys at all":                     func(s *ServerConfig) { s.TicketKeys, s.SessionTickets = nil, false },
		"another protocol":                   func(s *ServerConfig) { s.ALPN = []string{"h2"} },
		"a ticket from the future":           func(s *ServerConfig) { s.Now = func() time.Time { return time.Now().Add(-time.Hour) } },
		"another suite than the one offered": func(s *ServerConfig) { s.CipherSuites = []uint16{TLSCHACHA20POLY1305SHA256} },
	}
	for name, tweak := range cases {
		t.Run(name, func(t *testing.T) {
			scfg, ccfg, _ := resumptionConfigs(t)
			ccfg.ALPN = []string{"h2", "http/1.1"}
			if name != "another protocol" {
				scfg.ALPN = []string{"h2"}
			} else {
				scfg.ALPN = []string{"http/1.1"}
			}
			scfg.CipherSuites = []uint16{TLSAES128GCMSHA256, TLSCHACHA20POLY1305SHA256}
			ccfg.CipherSuites = []uint16{TLSAES128GCMSHA256, TLSCHACHA20POLY1305SHA256}
			connect(t, scfg, ccfg)
			if name == "another protocol" {
				// The ticket remembers h1; the same server now prefers h2.
				scfg.ALPN = []string{"h2"}
			}
			second := *scfg
			tweak(&second)
			cs, ss, cl, sl := connect(t, &second, ccfg)
			if cs.Resumed || ss.Resumed || cl != sl {
				t.Errorf("client %+v\nserver %+v", cs, ss)
			}
		})
	}
}

// A ticket for one name is not good for another: the hello names the server
// the client wants, and the ticket remembers the one it was issued for.
func TestATicketIsForOneServerName(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)
	connect(t, scfg, ccfg)
	other := *ccfg
	other.ServerName, other.InsecureSkipVerify = "other.test", true
	other.SessionCache = &fixedCache{s: cache.Get("localhost")}
	cs, ss, _, _ := connect(t, scfg, &other)
	if cs.Resumed || ss.Resumed {
		t.Fatalf("a ticket for localhost resumed a connection to other.test: %+v", ss)
	}
}

type fixedCache struct{ s *Session }

func (c *fixedCache) Get(string) *Session  { return c.s }
func (c *fixedCache) Put(string, *Session) {}

// A binder that is wrong is not a reason to start over: it means the client
// does not hold the PSK, and the handshake ends with decrypt_error.
func TestAWrongBinderEndsTheHandshake(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)
	connect(t, scfg, ccfg)
	s := cache.Get("localhost")
	s.PSK = bytes.Repeat([]byte{7}, len(s.PSK))
	bad := *ccfg
	bad.SessionCache = &fixedCache{s: s}
	_, _, cerr, serr := tcpPair(t, scfg, &bad)
	if d, ok := alertOf(serr); !ok || d != record.DecryptError {
		t.Errorf("the server: %v, want decrypt_error", serr)
	}
	if cerr == nil {
		t.Error("the client completed a handshake the server refused")
	}
}

// A ticket the server cannot open (random bytes in the place of a ticket) is
// ignored, not an error.
func TestAnUnknownTicketIsIgnored(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)
	connect(t, scfg, ccfg)
	s := cache.Get("localhost")
	s.Ticket = bytes.Repeat([]byte{9}, 120)
	bad := *ccfg
	bad.SessionCache = &fixedCache{s: s}
	cs, ss, _, _ := connect(t, scfg, &bad)
	if cs.Resumed || ss.Resumed {
		t.Error("a made-up ticket resumed")
	}
}

// A resumption after a HelloRetryRequest: the binder covers the second hello
// and the transcript with the request in it.
func TestResumptionAfterAHelloRetryRequest(t *testing.T) {
	scfg, ccfg, _ := resumptionConfigs(t)
	scfg.Groups = []uint16{handshake.GroupX25519MLKEM768}
	ccfg.Groups, ccfg.Shares = []uint16{handshake.GroupX25519, handshake.GroupX25519MLKEM768}, 1
	cs1, _, _, _ := connect(t, scfg, ccfg)
	if !cs1.HelloRetryRequest || cs1.Resumed {
		t.Fatalf("the first connection: %+v", cs1)
	}
	cs, ss, cl, sl := connect(t, scfg, ccfg)
	if !cs.Resumed || !ss.Resumed || !cs.HelloRetryRequest || cl != sl {
		t.Errorf("client %+v\nserver %+v", cs, ss)
	}
}

// A server that wants a client certificate resumes the session of one that
// presented it, and still reports who it was.
func TestResumptionRemembersTheClientCertificate(t *testing.T) {
	scfg, ccfg, _ := resumptionConfigs(t)
	cca, _ := clientPKI(t)
	cid := clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
	scfg.ClientAuth, scfg.ClientRoots = RequireClientCert, []*x509.Certificate{cca.Cert}
	ccfg.Identity = cid
	var states []ConnectionState
	for i := 0; i < 3; i++ {
		_, ss, _, _ := connect(t, scfg, ccfg)
		states = append(states, ss)
	}
	if states[0].Resumed || !states[1].Resumed || !states[2].Resumed {
		t.Fatalf("resumed: %v %v %v", states[0].Resumed, states[1].Resumed, states[2].Resumed)
	}
	for i, ss := range states {
		if len(ss.PeerCertificates) != 1 || !bytes.Equal(ss.PeerCertificates[0].Raw, cid.Chain[0]) || len(ss.VerifiedChain) < 2 {
			t.Errorf("connection %d: peer certificates %v, verified chain of %d", i+1, ss.PeerCertificates, len(ss.VerifiedChain))
		}
	}
}

// A client with no cache offers nothing and receives tickets it does not keep;
// a server that does not send tickets leaves the cache empty; tickets switched
// on with no key is a configuration error.
func TestResumptionIsOffOnEitherSide(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)
	noCache := *ccfg
	noCache.SessionCache = nil
	c, _ := NewClient(noCache)
	if c.Hello.Has(handshake.ExtPSKKeyExchangeModes) || c.Hello.Has(handshake.ExtPreSharedKey) {
		t.Error("a client with no cache offers resumption")
	}
	connect(t, scfg, &noCache)

	noTickets := *scfg
	noTickets.SessionTickets = false
	connect(t, &noTickets, ccfg)
	if cache.Len("localhost") != 0 {
		t.Errorf("%d sessions from a server that sends no tickets", cache.Len("localhost"))
	}

	noKey := *scfg
	noKey.TicketKeys = nil
	_, _, _, serr := tcpPair(t, &noKey, ccfg)
	if serr == nil || !strings.Contains(serr.Error(), "TicketKeys") {
		t.Errorf("tickets with no key: %v", serr)
	}
}

// pre_shared_key without psk_key_exchange_modes is refused (RFC 8446, 4.2.9);
// with modes that do not include psk_dhe_ke it is a full handshake.
func TestPSKModesAreRequiredWithATicket(t *testing.T) {
	ca, ids := testPKI(t)
	psk := func(ch *handshake.ClientHello) {
		ch.Extensions = append(ch.Extensions, handshake.PreSharedKeyExtension([]handshake.PSKIdentity{{Identity: []byte("a ticket")}}, [][]byte{make([]byte, 32)}))
	}
	t.Run("no modes", func(t *testing.T) {
		conn, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}})
		c := newRawClient(t, conn)
		go c.sendHello(ClientConfig{ServerName: "localhost"}, psk)
		go io.Copy(io.Discard, conn)
		if err := result(t, done); err == nil {
			t.Fatal("completed")
		} else if d, ok := alertOf(err); !ok || d != record.MissingExtension {
			t.Errorf("%v, want missing_extension", err)
		}
	})
	t.Run("another mode", func(t *testing.T) {
		conn, _, done := serve(t, &ServerConfig{Identity: ids[certs.ECDSAP256], SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}})
		c := newRawClient(t, conn)
		c.sendHello(ClientConfig{ServerName: "localhost"}, func(ch *handshake.ClientHello) {
			ch.Extensions = append(ch.Extensions, handshake.PSKModesExtension(0))
			psk(ch)
		})
		c.readServerHello()
		c.readFlight(ca.Pool(), "localhost")
		c.finish()
		if err := result(t, done); err != nil {
			t.Fatal(err)
		}
	})
}

// resumeFixture is a hello that offers a ticket the config can open, built
// without the client's own checks so the server's can be tried one by one.
func resumeFixture(t *testing.T, clientSuites []uint16, state *sessionState, mutate func(*handshake.ClientHello)) (*ServerConfig, *handshake.ClientHello, []byte) {
	t.Helper()
	cfg := &ServerConfig{Identity: testIdentity(t), CipherSuites: []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384}, Now: func() time.Time { return time.Unix(1_800_000_100, 0) },
		ticketOpen: func([]byte) (*sessionState, bool) { return state, true }}
	c, err := NewClient(ClientConfig{CipherSuites: clientSuites})
	if err != nil {
		t.Fatal(err)
	}
	ch := *c.Hello
	ch.Extensions = append(append([]handshake.Extension(nil), ch.Extensions...), handshake.PSKModesExtension(pskDHEKE))
	if mutate != nil {
		mutate(&ch)
	}
	body, err := withBinder(&ch, &Session{Suite: state.Suite, PSK: state.PSK, Ticket: []byte("ticket")}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := handshake.ParseClientHello(body)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, parsed, record.Message{Type: record.ClientHello, Body: body}.Marshal()
}

func goodState() *sessionState {
	return &sessionState{Suite: TLSAES128GCMSHA256, PSK: bytes.Repeat([]byte{5}, 32), Created: time.Unix(1_800_000_000, 0)}
}

// The server's reasons for not resuming, one at a time, on a hello whose binder
// is right: each one gives no resumption and no error.
func TestEachReasonNotToResume(t *testing.T) {
	t.Run("the control: everything right resumes", func(t *testing.T) {
		cfg, ch, raw := resumeFixture(t, nil, goodState(), nil)
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res == nil {
			t.Fatalf("%v %v", res, err)
		}
	})
	t.Run("the client does not offer the ticket's suite", func(t *testing.T) {
		cfg, ch, raw := resumeFixture(t, []uint16{TLSCHACHA20POLY1305SHA256}, goodState(), nil)
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res != nil {
			t.Fatalf("%v %v", res, err)
		}
	})
	t.Run("the client's modes leave out psk_dhe_ke", func(t *testing.T) {
		cfg, ch, raw := resumeFixture(t, nil, goodState(), func(ch *handshake.ClientHello) {
			ch.Extensions = replace(ch.Extensions, handshake.PSKModesExtension(0))
		})
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res != nil {
			t.Fatalf("%v %v", res, err)
		}
	})
	t.Run("a client certificate is required and the session has none", func(t *testing.T) {
		cfg, ch, raw := resumeFixture(t, nil, goodState(), nil)
		cfg.ClientAuth = RequireClientCert
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res != nil {
			t.Fatalf("%v %v", res, err)
		}
		cca, _ := clientPKI(t)
		cid := clientCert(t, cca, certs.ECDSAP256, time.Unix(1_800_000_000, 0).Add(-time.Minute), time.Hour, x509.ExtKeyUsageClientAuth)
		st := goodState()
		st.PeerCerts = cid.Chain
		cfg, ch, raw = resumeFixture(t, nil, st, nil)
		cfg.ClientAuth, cfg.ClientRoots = RequireClientCert, []*x509.Certificate{cca.Cert}
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res == nil || len(res.verified) < 2 {
			t.Fatalf("with a certificate: %v %v", res, err)
		}
		// The CA is no longer trusted, or the certificate has run out.
		other, _ := clientPKI(t)
		cfg.ClientRoots = []*x509.Certificate{other.Cert}
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res != nil {
			t.Errorf("a client certificate of a CA no longer trusted: %v %v", res, err)
		}
		cfg.ClientRoots = []*x509.Certificate{cca.Cert}
		cfg.Now = func() time.Time { return time.Unix(1_800_000_100, 0).Add(3 * time.Hour) }
		if res, err := tryResume(cfg, ch, raw, nil, &Negotiated{}); err != nil || res != nil {
			t.Errorf("an expired client certificate: %v %v", res, err)
		}
	})
	t.Run("after a retry, the hash is not the PSK's", func(t *testing.T) {
		cfg, ch, raw := resumeFixture(t, nil, goodState(), nil)
		sha384, _ := keysched.SuiteByID(TLSAES256GCMSHA384)
		if res, err := tryResume(cfg, ch, raw, keysched.NewTranscript(sha384), &Negotiated{}); err != nil || res != nil {
			t.Fatalf("%v %v", res, err)
		}
	})
}

// The client offers a session only while it is good, and only to a config that
// would trust the server it came from now: a cache shared with a client that did
// not verify must not carry its sessions to one that does.
func TestClientOffersOnlyAGoodSession(t *testing.T) {
	scfg, ccfg, cache := resumptionConfigs(t)

	// A session from a server nobody here trusts, got by a client that does not verify.
	rogue, err := certs.NewCA("rogue CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rogueID, err := rogue.IssueServer([]string{"localhost"}, certs.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rogueServer := &ServerConfig{Identity: rogueID, SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}}
	insecure := *ccfg
	insecure.Roots, insecure.InsecureSkipVerify = nil, true
	connect(t, rogueServer, &insecure)
	unverified := cache.Get("localhost")
	if unverified == nil || len(unverified.VerifiedChain) != 0 {
		t.Fatalf("a session from an unverified connection: %+v", unverified)
	}

	connect(t, scfg, ccfg)
	good := cache.Get("localhost")
	if good == nil || len(good.VerifiedChain) == 0 {
		t.Fatalf("a session from a verified connection: %+v", good)
	}
	good.Lifetime = MaxTicketLifetime

	now := good.Created
	offered := func(cfg ClientConfig, s *Session, at time.Time) bool {
		cfg.SessionCache, cfg.Now = &fixedCache{s: s}, func() time.Time { return at }
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return c.Hello.Has(handshake.ExtPreSharedKey)
	}
	if !offered(*ccfg, good, now) {
		t.Error("a good session was not offered")
	}
	if offered(*ccfg, unverified, now) {
		t.Error("a session from a server that was never verified was offered to a client that verifies")
	}
	if !offered(insecure, unverified, now) || !offered(insecure, good, now) {
		t.Error("a client that does not verify should offer any session")
	}
	elsewhere := *ccfg
	elsewhere.Roots = []*x509.Certificate{rogue.Cert}
	if offered(elsewhere, good, now) {
		t.Error("a session was offered to a config whose roots do not vouch for its server")
	}
	renamed := *ccfg
	renamed.ServerName = "other.test"
	if offered(renamed, good, now) {
		t.Error("a session was offered for a name its certificate does not cover")
	}
	if offered(*ccfg, good, now.Add(3*24*time.Hour)) {
		t.Error("a session was offered after its server's certificate had run out")
	}
	if offered(*ccfg, good, now.Add(8*24*time.Hour)) {
		t.Error("an expired session was offered")
	}
	good.Suite = TLSCHACHA20POLY1305SHA256
	only := *ccfg
	only.CipherSuites = []uint16{TLSAES128GCMSHA256}
	if offered(only, good, now) {
		t.Error("a session for a suite the hello does not offer was offered")
	}
}

func TestClientRefusesAnotherSelectedIdentity(t *testing.T) {
	tr, err := rfc8448.LoadResumed()
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := handshake.ParseClientHello(tr.ClientHello[record.MessageHeaderLen:])
	priv, _ := ecdh.X25519().NewPrivateKey(tr.ClientX25519Private)
	sh, _ := handshake.ParseServerHello(tr.ServerHello[record.MessageHeaderLen:])
	for _, idx := range []uint16{1, 2, 65535} {
		c := presetClient(ch, handshake.GroupX25519, priv, tr.ClientHello, nil)
		c.session = &Session{Suite: TLSAES128GCMSHA256, PSK: tr.PSK, Ticket: ch.PSKIdentities[0].Identity}
		bad := *sh
		bad.SelectedIdentity = &idx
		_, err := c.ProcessServerHello(&bad)
		if d, ok := alertOf(err); !ok || d != record.IllegalParameter {
			t.Errorf("identity %d: %v", idx, err)
		}
	}
}

// After a HelloRetryRequest that picks a suite with another hash, the second
// hello cannot carry the ticket: its binder would be over a transcript the
// PSK was not made for.
func TestRetryDropsATicketOfAnotherHash(t *testing.T) {
	cache := NewSessionCache()
	cache.Put("a.test", &Session{ServerName: "a.test", Suite: TLSAES128GCMSHA256, PSK: make([]byte, 32), Ticket: []byte("t"), Created: time.Now(), Lifetime: time.Hour})
	c, err := NewClient(ClientConfig{ServerName: "a.test", InsecureSkipVerify: true, SessionCache: cache, Groups: []uint16{handshake.GroupX25519, handshake.GroupSecp256r1}, Shares: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Hello.Has(handshake.ExtPreSharedKey) {
		t.Fatal("the ticket was not offered")
	}
	for _, tc := range []struct {
		suite uint16
		keeps bool
	}{{TLSAES128GCMSHA256, true}, {TLSCHACHA20POLY1305SHA256, true}, {TLSAES256GCMSHA384, false}} {
		msg, err := (&handshake.ServerHello{LegacyVersion: handshake.VersionTLS12, Random: handshake.HelloRetryRequestRandom, SessionID: c.Hello.SessionID, CipherSuite: tc.suite,
			Extensions: []handshake.Extension{handshake.SelectedVersionExtension(handshake.VersionTLS13), handshake.RetryKeyShareExtension(handshake.GroupSecp256r1)}}).Message()
		if err != nil {
			t.Fatal(err)
		}
		hrr, err := handshake.ParseServerHello(msg.Body)
		if err != nil {
			t.Fatal(err)
		}
		second, err := c.Retry(hrr)
		if err != nil {
			t.Fatalf("%s: %v", handshake.CipherSuiteName(tc.suite), err)
		}
		if second.Hello.Has(handshake.ExtPreSharedKey) != tc.keeps {
			t.Errorf("%s: ticket kept = %v, want %v", handshake.CipherSuiteName(tc.suite), !tc.keeps, tc.keeps)
		}
	}
}

// What the client does with a NewSessionTicket: a lifetime of zero means "do not
// keep it", and no lifetime is believed past seven days.
func TestClientKeepsTicketsAsTheyAreMeant(t *testing.T) {
	ca, ids := testPKI(t)
	cache := NewSessionCache()
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(10 * time.Second))
	b.SetDeadline(time.Now().Add(10 * time.Second))
	defer a.Close()
	defer b.Close()
	client := ClientConn(a, &ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, SessionCache: cache})
	srv := Server(b, &ServerConfig{Identity: ids[certs.ECDSAP256]})
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	send := func(life uint32) {
		nst, _ := (&handshake.NewSessionTicket{Lifetime: life, Nonce: []byte{0}, Ticket: []byte("a ticket")}).Message()
		srv.wr.Write(record.Handshake, nst.Raw)
	}
	go func() {
		send(0)
		send(30 * 24 * 3600)
		srv.Write([]byte("done"))
	}()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	if cache.Len("localhost") != 1 {
		t.Fatalf("%d sessions kept, want the one with a lifetime", cache.Len("localhost"))
	}
	if s := cache.Get("localhost"); s == nil || s.Lifetime != MaxTicketLifetime {
		t.Errorf("a lifetime of 30 days was kept as %v", s)
	}
}

// A chain too big to keep in a ticket gets no ticket, and nothing is written.
func TestNoTicketForAnOversizedPeerChain(t *testing.T) {
	cfg := &ServerConfig{SessionTickets: true, TicketKeys: []TicketKey{mustTicketKey(t)}}
	suite, _ := keysched.SuiteByID(TLSAES128GCMSHA256)
	big := [][]byte{make([]byte, 20<<10)}
	many := make([][]byte, 300)
	for _, chain := range [][][]byte{big, many} {
		c := &Conn{} // a write would find no writer and panic
		if err := c.sendTickets(cfg, suite, make([]byte, 32), "a", "", chain); err != nil {
			t.Fatal(err)
		}
	}
}

// A server that no longer trusts the CA of a client certificate, or no longer
// asks for one, does not carry the old session over as if nothing had changed.
func TestResumptionAfterTheServersClientPolicyChanges(t *testing.T) {
	scfg, ccfg, _ := resumptionConfigs(t)
	cca, _ := clientPKI(t)
	cid := clientCert(t, cca, certs.ECDSAP256, time.Now(), time.Hour, x509.ExtKeyUsageClientAuth)
	scfg.ClientAuth, scfg.ClientRoots = RequireClientCert, []*x509.Certificate{cca.Cert}
	ccfg.Identity = cid
	connect(t, scfg, ccfg)

	t.Run("the CA is no longer trusted", func(t *testing.T) {
		connect(t, scfg, ccfg)
		other, _ := clientPKI(t)
		changed := *scfg
		changed.ClientRoots = []*x509.Certificate{other.Cert}
		_, _, _, serr := tcpPair(t, &changed, ccfg)
		if serr == nil {
			t.Fatal("a certificate from a CA that is no longer trusted was accepted")
		}
	})
	t.Run("client certificates are no longer asked for", func(t *testing.T) {
		connect(t, scfg, ccfg)
		changed := *scfg
		changed.ClientAuth, changed.ClientRoots = NoClientCert, nil
		cs, ss, _, _ := connect(t, &changed, ccfg)
		if !cs.Resumed || !ss.Resumed || len(ss.PeerCertificates) != 0 {
			t.Errorf("resumed %v/%v, %d peer certificates", cs.Resumed, ss.Resumed, len(ss.PeerCertificates))
		}
	})
}
