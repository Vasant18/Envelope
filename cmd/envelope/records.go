package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/Vasant18/Envelope/record"
)

// printer writes one line per record. It is shared by the connections of a
// tap, so lines from the two directions do not tear.
type printer struct {
	mu sync.Mutex
	w  io.Writer
}

type streamStats struct {
	records int
	bytes   int
	byType  map[record.ContentType]int
}

func (s *streamStats) String() string {
	var parts []string
	for _, t := range []record.ContentType{record.Handshake, record.ChangeCipherSpec, record.Alert, record.ApplicationData} {
		if n := s.byType[t]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, t))
		}
	}
	if len(parts) == 0 {
		return "no records"
	}
	return fmt.Sprintf("%d records (%s), %d bytes", s.records, strings.Join(parts, ", "), s.bytes)
}

// stream reads records from r until it ends or stops making sense, printing
// each one. label is a short prefix such as "[1] c→s".
func (p *printer) stream(r io.Reader, label string) *streamStats {
	st := &streamStats{byType: map[record.ContentType]int{}}
	rd := record.NewReader(r)
	for {
		rec, err := rd.Read()
		if err != nil {
			switch {
			case err == io.EOF:
			case errors.Is(err, io.ErrUnexpectedEOF):
				p.linef("%s  stream ended in the middle of a record", label)
			default:
				p.linef("%s  stopped reading records: %v", label, err)
			}
			return st
		}
		st.records++
		st.bytes += record.HeaderLen + len(rec.Fragment)
		st.byType[rec.Type]++
		what := describe(rec)
		if rec.Type == record.ApplicationData && st.byType[record.ApplicationData] == 1 && st.byType[record.Handshake] == 1 {
			what += " (in TLS 1.3 the rest of the handshake hides in this type too)"
		}
		p.linef("%s #%-2d %-18s %#04x  len %5d  %s", label, st.records, rec.Type, rec.Version, len(rec.Fragment), what)
	}
}

func (p *printer) linef(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.w, format+"\n", args...)
}

// describe says what a record's fragment holds, as far as can be told from
// the bytes alone: plaintext records are decoded, protected ones are not.
func describe(rec record.Record) string {
	f := rec.Fragment
	switch rec.Type {
	case record.Handshake:
		return describeHandshake(f)
	case record.ChangeCipherSpec:
		if len(f) == 1 && f[0] == 1 {
			return "switch to encrypted records (a dummy in TLS 1.3, which ignores it)"
		}
		return "malformed change_cipher_spec"
	case record.Alert:
		if a, err := record.ParseAlert(f); err == nil && (a.Level == record.LevelWarning || a.Level == record.LevelFatal) {
			return fmt.Sprintf("%s %s", a.Level, a.Description)
		}
		return "encrypted alert"
	case record.ApplicationData:
		return "encrypted"
	}
	return ""
}

const unaligned = "does not start at a message boundary: encrypted (TLS 1.2 after its change_cipher_spec), or the middle of a split message"

func describeHandshake(f []byte) string {
	msgs, rest := record.SplitMessages(f)
	var names []string
	for _, m := range msgs {
		if !m.Type.Known() && !m.Type.Legacy() {
			return unaligned
		}
		names = append(names, fmt.Sprintf("%s(%d)", m.Type, len(m.Body)))
	}
	switch {
	case len(rest) >= record.MessageHeaderLen && (record.HandshakeType(rest[0]).Known() || record.HandshakeType(rest[0]).Legacy()):
		n := int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
		if n > record.DefaultMaxMessage {
			return unaligned
		}
		names = append(names, fmt.Sprintf("%s starts here: %d of %d bytes", record.HandshakeType(rest[0]), len(rest)-record.MessageHeaderLen, n))
	case len(rest) > 0:
		return unaligned
	}
	if len(names) == 0 {
		return "empty"
	}
	return strings.Join(names, ", ")
}

// runRecords parses a captured byte stream of records and prints them.
func runRecords(args []string) error {
	fs := flag.NewFlagSet("records", flag.ContinueOnError)
	asHex := fs.Bool("hex", false, "the input is hex text, such as Wireshark's Copy as Hex Stream")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: envelope records [-hex] <file|->")
	}
	in, closeIn, err := openInput(fs.Arg(0), *asHex)
	if err != nil {
		return err
	}
	defer closeIn()
	p := &printer{w: os.Stdout}
	st := p.stream(in, "")
	fmt.Println(st)
	return nil
}

// openInput opens a file, or standard input for "-". With asHex the content
// is hex text, with spaces, colons and a leading 0x allowed.
func openInput(name string, asHex bool) (io.Reader, func(), error) {
	var in io.Reader = os.Stdin
	closeIn := func() {}
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, nil, err
		}
		in, closeIn = f, func() { f.Close() }
	}
	if !asHex {
		return in, closeIn, nil
	}
	raw, err := io.ReadAll(in)
	closeIn()
	if err != nil {
		return nil, nil, err
	}
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ':' {
			return -1
		}
		return r
	}, string(raw))
	clean = strings.TrimPrefix(clean, "0x")
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, nil, fmt.Errorf("bad hex: %w", err)
	}
	return strings.NewReader(string(b)), func() {}, nil
}
