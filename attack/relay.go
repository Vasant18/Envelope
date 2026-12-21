// Package attack is a lab of attacks on a live TLS 1.3 connection: an
// attacker who sits between a client and a server and reads, changes, drops,
// repeats and invents records, and the part of the protocol that stops each
// one, or does not. Everything runs against this project's own client and
// server.
package attack

import (
	"net"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/record"
)

// Direction is which way a record is travelling.
type Direction int

const (
	ToServer Direction = iota
	ToClient
)

func (d Direction) String() string {
	if d == ToServer {
		return "client to server"
	}
	return "server to client"
}

// Hook sees every record the attacker relays and returns what to send on in
// its place: the record itself to pass it, nothing to drop it, a changed
// copy, or several records. n counts the records in that direction from the
// start of the connection. A hook is called from two goroutines, one for each
// direction.
type Hook func(d Direction, n int, rec record.Record) []record.Record

// Relay is the attacker: two connections, one to each end, and a hook that
// decides what crosses.
type Relay struct {
	mu   sync.Mutex
	seen [2][]record.Record
	conn [4]net.Conn
	hook Hook
}

// NewRelay returns the two ends to give to a client and a server. A nil hook
// passes everything.
func NewRelay(hook Hook) (clientEnd, serverEnd net.Conn, r *Relay) {
	cA, cB := net.Pipe()
	sB, sA := net.Pipe()
	r = &Relay{hook: hook, conn: [4]net.Conn{cA, cB, sB, sA}}
	deadline := time.Now().Add(20 * time.Second)
	for _, c := range r.conn {
		c.SetDeadline(deadline)
	}
	go r.pump(ToServer, cB, sB)
	go r.pump(ToClient, sB, cB)
	return cA, sA, r
}

// Seen returns every record that crossed in one direction, as the sender sent
// it: the attacker's recording of the connection.
func (r *Relay) Seen(d Direction) []record.Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]record.Record(nil), r.seen[d]...)
}

// Close hangs up on both ends.
func (r *Relay) Close() {
	for _, c := range r.conn {
		c.Close()
	}
}

// HangUp closes the relay's side of the connection to one end, so that end
// reads a clean end of stream, as if the other had gone away.
func (r *Relay) HangUp(d Direction) {
	if d == ToServer {
		r.conn[2].Close()
	} else {
		r.conn[1].Close()
	}
}

// Inject writes raw bytes toward one end, as if the other had sent them.
func (r *Relay) Inject(d Direction, raw []byte) error {
	out := r.conn[2] // the connection to the server
	if d == ToClient {
		out = r.conn[1] // the connection to the client
	}
	_, err := out.Write(raw)
	return err
}

func (r *Relay) pump(d Direction, from, to net.Conn) {
	rd := record.NewReader(from)
	for n := 0; ; n++ {
		rec, err := rd.Read()
		if err != nil {
			// The sender is gone, or sent something that is not a record: tell
			// the other end by hanging up.
			to.Close()
			return
		}
		r.mu.Lock()
		r.seen[d] = append(r.seen[d], rec)
		r.mu.Unlock()
		out := []record.Record{rec}
		if r.hook != nil {
			out = r.hook(d, n, rec)
		}
		for _, o := range out {
			if _, err := to.Write(o.Marshal()); err != nil {
				from.Close() // nobody to deliver to: let the sender find out
				return
			}
		}
	}
}
