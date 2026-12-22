package tls13

import (
	"crypto/x509"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/certs"
)

// Session is what a client keeps of a connection to resume it: the ticket the
// server gave, the PSK that goes with it and what is needed to offer it.
type Session struct {
	ServerName string
	Suite      uint16
	PSK        []byte
	Ticket     []byte
	AgeAdd     uint32
	Lifetime   time.Duration
	Created    time.Time
	ALPN       string

	// PeerCertificates is the chain the server presented in the handshake this
	// session came from, for a resumed connection to report: a resumption has no
	// Certificate message.
	PeerCertificates []*x509.Certificate
	VerifiedChain    []*x509.Certificate
}

// trusted says whether the session's server is one this config would trust
// now, and returns the verified path to report. A session from a connection
// that did not verify the chain is not good for a client that does.
func (s *Session) trusted(cfg *ClientConfig, now time.Time) ([]*x509.Certificate, bool) {
	if cfg.InsecureSkipVerify {
		return s.VerifiedChain, true
	}
	if len(s.PeerCertificates) == 0 {
		return nil, false
	}
	ders := make([][]byte, len(s.PeerCertificates))
	for i, c := range s.PeerCertificates {
		ders[i] = c.Raw
	}
	chain, err := certs.VerifyChain(ders, certs.VerifyOptions{Roots: cfg.Roots, DNSName: cfg.ServerName, Now: now, Usage: x509.ExtKeyUsageServerAuth})
	return chain, err == nil
}

// MaxTicketLifetime is the longest a ticket may be used, whatever its server
// says (RFC 8446, section 4.6.1).
const MaxTicketLifetime = 7 * 24 * time.Hour

func (s *Session) expired(now time.Time) bool {
	life := min(s.Lifetime, MaxTicketLifetime)
	return life <= 0 || now.Before(s.Created) || now.Sub(s.Created) >= life
}

// SessionCache is where a client keeps sessions between connections, by the
// name of the server.
type SessionCache interface {
	// Get returns a session for the key, or nil. A ticket should be used once,
	// so a cache hands out each session once.
	Get(key string) *Session
	Put(key string, s *Session)
}

const maxSessionsPerKey = 8

// MemorySessionCache keeps sessions in memory.
type MemorySessionCache struct {
	mu       sync.Mutex
	sessions map[string][]*Session
	now      func() time.Time
}

func NewSessionCache() *MemorySessionCache {
	return &MemorySessionCache{sessions: map[string][]*Session{}, now: time.Now}
}

func (c *MemorySessionCache) Put(key string, s *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := append(c.sessions[key], s)
	if len(list) > maxSessionsPerKey {
		list = list[len(list)-maxSessionsPerKey:]
	}
	c.sessions[key] = list
}

// Get returns the newest session that has not expired, and removes it.
func (c *MemorySessionCache) Get(key string) *Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.sessions[key]
	for len(list) > 0 {
		s := list[len(list)-1]
		list = list[:len(list)-1]
		if !s.expired(c.now()) {
			c.sessions[key] = list
			return s
		}
	}
	delete(c.sessions, key)
	return nil
}

// Len is the number of sessions held for a key.
func (c *MemorySessionCache) Len(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sessions[key])
}
