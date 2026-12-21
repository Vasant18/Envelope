package attack

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/Vasant18/Envelope/record"
)

// counter numbers the records of each direction seen since a point in time.
type counter struct {
	mu sync.Mutex
	n  [2]int
}

func (c *counter) next(d Direction) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[d]++
	return c.n[d] - 1
}

func clone(rec record.Record) record.Record {
	rec.Fragment = append([]byte(nil), rec.Fragment...)
	return rec
}

func isMAC(err error) bool {
	var re *record.Error
	return errors.As(err, &re) && re.Alert == record.BadRecordMAC
}

func bitFlip(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	changes := []struct {
		what   string
		toward Direction
		change func(*record.Record)
	}{
		{"one bit of the encrypted content", ToServer, func(rec *record.Record) { rec.Fragment[3] ^= 1 }},
		{"one bit of the authentication tag", ToServer, func(rec *record.Record) { rec.Fragment[len(rec.Fragment)-1] ^= 0x80 }},
		{"the version in the record header, which is sent in the clear", ToServer, func(rec *record.Record) { rec.Version = record.VersionTLS10 }},
		{"one bit of the encrypted content", ToClient, func(rec *record.Record) { rec.Fragment[0] ^= 1 }},
	}
	for _, c := range changes {
		var count counter
		s := e.session(func(s *session) Hook {
			return func(d Direction, n int, rec record.Record) []record.Record {
				if s.armed.Load() && d == c.toward && count.next(d) == 0 {
					rec = clone(rec)
					c.change(&rec)
				}
				return []record.Record{rec}
			}
		}, nil, nil)
		if !s.ok() {
			return nil, fmt.Errorf("the handshake failed before the attack began: %v / %v", s.cerr, s.serr)
		}
		s.arm()
		sender, receiver, who := s.client, s.server, "server"
		if c.toward == ToClient {
			sender, receiver, who = s.server, s.client, "client"
		}
		go sender.Write([]byte("transfer 100 to alice"))
		r.step("attacker", "changes %s of the first data record going %s", c.what, c.toward)
		got, err := readN(receiver, 21)
		r.step(who, "%s", say(err))
		if err == nil || len(got) > 0 || !isMAC(err) {
			r.Verdict = NotStopped
		}
		s.close()
	}
	return r, nil
}

func replay(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	var count counter
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if s.armed.Load() && d == ToServer && count.next(d) == 0 {
				return []record.Record{rec, rec} // the same record, twice
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s.close()
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	go s.client.Write([]byte("transfer 100 to alice"))
	r.step("attacker", "records the client's data record and sends it twice")
	got, err := readN(s.server, 21)
	r.step("server", "reads %q", got)
	if err != nil {
		return nil, err
	}
	_, err = s.server.Read(make([]byte, 21))
	r.step("server", "the copy: %s", say(err))
	if !isMAC(err) {
		r.Verdict = NotStopped
	}
	return r, nil
}

func reorder(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	var count counter
	var held record.Record
	var mu sync.Mutex
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if !s.armed.Load() || d != ToServer {
				return []record.Record{rec}
			}
			mu.Lock()
			defer mu.Unlock()
			switch count.next(d) {
			case 0:
				held = rec
				return nil
			case 1:
				return []record.Record{rec, held}
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s.close()
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	go func() {
		s.client.Write([]byte("first. "))
		s.client.Write([]byte("second."))
	}()
	r.step("attacker", "holds the client's first data record back and delivers it after the second")
	got, err := readN(s.server, 14)
	r.step("server", "%s (it read %q)", say(err), got)
	if err == nil || !isMAC(err) {
		r.Verdict = NotStopped
	}
	return r, nil
}

func drop(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}
	var count counter
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if s.armed.Load() && d == ToServer && count.next(d) == 1 {
				return nil // the middle record
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s.close()
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	go func() {
		s.client.Write([]byte("one. "))
		s.client.Write([]byte("two. "))
		s.client.Write([]byte("three."))
	}()
	r.step("attacker", "drops the client's second data record")
	first, err := readN(s.server, 5)
	r.step("server", "reads %q", first)
	if err != nil {
		return nil, err
	}
	rest, err := readN(s.server, 6)
	r.step("server", "the next record: %s (it read %q)", say(err), rest)
	if err == nil || !isMAC(err) {
		r.Verdict = NotStopped
	}
	return r, nil
}

func truncate(e *Env) (*Result, error) {
	r := &Result{Verdict: Stopped}

	// Cut the connection before the end: the last data record and the
	// close_notify never arrive.
	var cut counter
	s := e.session(func(s *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if s.armed.Load() && d == ToServer {
				switch cut.next(d) {
				case 0:
					return []record.Record{rec}
				default:
					s.relay.HangUp(ToServer) // hang up instead of passing the rest on
					return nil
				}
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	if !s.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s.cerr, s.serr)
	}
	s.arm()
	go func() {
		s.client.Write([]byte("PART ONE. "))
		s.client.Write([]byte("PART TWO."))
		s.client.CloseWrite()
	}()
	r.step("attacker", "lets the first data record through, then drops the rest, close_notify included, and hangs up")
	got, err := readN(s.server, 10)
	r.step("server", "reads %q", got)
	if err != nil {
		return nil, err
	}
	_, err = s.server.Read(make([]byte, 10))
	r.step("server", "the end of the stream: %s", say(err))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		r.Verdict = NotStopped
	}
	s.close()

	// Drop only the last data record and pass the close_notify on.
	var last counter
	s2 := e.session(func(h *session) Hook {
		return func(d Direction, n int, rec record.Record) []record.Record {
			if h.armed.Load() && d == ToServer && last.next(d) == 1 {
				return nil
			}
			return []record.Record{rec}
		}
	}, nil, nil)
	defer s2.close()
	if !s2.ok() {
		return nil, fmt.Errorf("the handshake failed: %v / %v", s2.cerr, s2.serr)
	}
	s2.arm()
	go func() {
		s2.client.Write([]byte("PART ONE. "))
		s2.client.Write([]byte("PART TWO."))
		s2.client.CloseWrite()
	}()
	r.step("attacker", "drops only the last data record and delivers the genuine close_notify")
	got2, err := readN(s2.server, 10)
	r.step("server", "reads %q", got2)
	if err != nil {
		return nil, err
	}
	_, err = s2.server.Read(make([]byte, 10))
	r.step("server", "the close_notify: %s", say(err))
	if !isMAC(err) {
		r.Verdict = NotStopped
	}
	return r, nil
}
