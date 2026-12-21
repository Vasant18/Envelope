package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
	"github.com/Vasant18/Envelope/tls13"
)

// runDecrypt reads the two directions of a captured TLS 1.3 connection and a
// key log, decrypts every record and prints the conversation, the way
// Wireshark does with the same files.
func runDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	keylog := fs.String("keylog", os.Getenv("SSLKEYLOGFILE"), "key log file in the SSLKEYLOGFILE format (default: $SSLKEYLOGFILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 || *keylog == "" {
		return errors.New("usage: envelope decrypt -keylog keys.log client-to-server.bin server-to-client.bin")
	}
	var data [3][]byte
	for i, name := range []string{fs.Arg(0), fs.Arg(1), *keylog} {
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		data[i] = b
	}
	return decryptConversation(os.Stdout, data[0], data[1], data[2])
}

// keyLogSecrets reads a key log into secrets by label and client random.
func keyLogSecrets(log []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	sc := bufio.NewScanner(bytes.NewReader(log))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("key log line %q is not LABEL RANDOM SECRET", line)
		}
		secret, err := hex.DecodeString(f[2])
		if err != nil {
			return nil, fmt.Errorf("key log line for %s: %w", f[0], err)
		}
		out[f[0]+" "+strings.ToLower(f[1])] = secret
	}
	return out, sc.Err()
}

// streamLine is one printed line, whose text may be filled in later (a
// Finished message is checked against the other direction's records).
type streamLine struct{ text string }

type decrypted struct {
	lines []*streamLine
	msgs  []record.Message // every handshake message, in order
	// finished lists the Finished messages with the line to complete.
	finished []finishedAt
	hsSecret []byte
	err      error
}

type finishedAt struct {
	msg  int // index in msgs
	line *streamLine
}

func decryptConversation(w io.Writer, clientData, serverData, keyLogData []byte) error {
	secrets, err := keyLogSecrets(keyLogData)
	if err != nil {
		return err
	}
	client, err := firstMessage(clientData, record.ClientHello)
	if err != nil {
		return fmt.Errorf("client stream: %w", err)
	}
	ch, err := handshake.ParseClientHello(client.Body)
	if err != nil {
		return fmt.Errorf("client stream: %w", err)
	}
	serverMsg, err := firstMessage(serverData, record.ServerHello)
	if err != nil {
		return fmt.Errorf("server stream: %w", err)
	}
	sh, err := handshake.ParseServerHello(serverMsg.Body)
	if err != nil {
		return fmt.Errorf("server stream: %w", err)
	}
	if sh.IsHelloRetryRequest() {
		return errors.New("this capture starts with a HelloRetryRequest, which decrypt does not follow")
	}
	suite, ok := keysched.SuiteByID(sh.CipherSuite)
	if !ok {
		return fmt.Errorf("cipher suite %#04x is not one this code can decrypt", sh.CipherSuite)
	}
	random := hex.EncodeToString(ch.Random[:])
	need := func(label string) ([]byte, error) {
		s, ok := secrets[label+" "+random]
		if !ok {
			return nil, fmt.Errorf("the key log has no %s for client random %s", label, random)
		}
		return s, nil
	}

	fmt.Fprintf(w, "client random %s\ncipher suite  %s\n", random, suite.Name)
	sides := []struct {
		name, dir, hsLabel, apLabel string
		data                        []byte
	}{
		{"client → server", "c→s", keysched.LabelClientHandshake, keysched.LabelClientTraffic0, clientData},
		{"server → client", "s→c", keysched.LabelServerHandshake, keysched.LabelServerTraffic0, serverData},
	}
	var results [2]*decrypted
	for i, s := range sides {
		hs, err := need(s.hsLabel)
		if err != nil {
			return err
		}
		ap, err := need(s.apLabel)
		if err != nil {
			return err
		}
		results[i] = decryptStream(s.data, suite, hs, ap)
	}

	// Check each Finished against the transcript, which runs in protocol order:
	// the ClientHello, the server's messages through its Finished, then the
	// client's before its own Finished.
	tx := keysched.NewTranscript(suite)
	tx.Add(results[0].msgs[0].Raw)
	verify := func(r *decrypted, from int) (stop bool) {
		for i := from; i < len(r.msgs); i++ {
			m := r.msgs[i]
			if m.Type != record.Finished {
				tx.Add(m.Raw)
				continue
			}
			var line *streamLine
			for _, f := range r.finished {
				if f.msg == i {
					line = f.line
				}
			}
			key, err := keysched.FinishedKey(suite, r.hsSecret)
			if err == nil && line != nil {
				want := keysched.FinishedVerifyData(suite, key, tx.Sum())
				if bytes.Equal(want, m.Body) {
					line.text += "  ✓ verify_data matches the transcript"
				} else {
					line.text += "  ✗ verify_data does not match the transcript"
				}
			}
			tx.Add(m.Raw)
			return true
		}
		return false
	}
	verify(results[1], 0)
	verify(results[0], 1)

	for i, s := range sides {
		fmt.Fprintf(w, "\n%s\n", s.name)
		for _, l := range results[i].lines {
			fmt.Fprintln(w, l.text)
		}
		if results[i].err != nil {
			fmt.Fprintf(w, "  stopped: %v\n", results[i].err)
		}
	}
	for i, s := range sides {
		if results[i].err != nil {
			return fmt.Errorf("%s: %w", s.dir, results[i].err)
		}
	}
	return nil
}

func firstMessage(data []byte, want record.HandshakeType) (record.Message, error) {
	msg, err := record.NewMessageReader(record.NewReader(bytes.NewReader(data))).Next()
	if err != nil {
		return record.Message{}, err
	}
	if msg.Type != want {
		return record.Message{}, fmt.Errorf("first message is %s, want %s", msg.Type, want)
	}
	return msg, nil
}

// decryptStream follows one direction: plaintext records, then records under
// the handshake key until this side's Finished, then records under the
// application key (and the next keys after a KeyUpdate).
func decryptStream(data []byte, suite keysched.Suite, hsSecret, apSecret []byte) *decrypted {
	d := &decrypted{hsSecret: hsSecret}
	add := func(format string, args ...any) *streamLine {
		l := &streamLine{text: fmt.Sprintf(format, args...)}
		d.lines = append(d.lines, l)
		return l
	}

	rd := record.NewReader(bytes.NewReader(data))
	phase := "plaintext"
	var prot *record.Protector
	var pending []byte
	for n := 1; ; n++ {
		rec, err := rd.Read()
		if err != nil {
			if err != io.EOF {
				d.err = err
			}
			return d
		}
		head := fmt.Sprintf("  #%-2d %5d bytes  ", n, record.HeaderLen+len(rec.Fragment))

		if rec.Type != record.ApplicationData {
			switch rec.Type {
			case record.Handshake:
				msgs, rest := record.SplitMessages(rec.Fragment)
				if len(rest) != 0 {
					d.err = errors.New("a plaintext handshake message is split across records")
					return d
				}
				for _, m := range msgs {
					d.msgs = append(d.msgs, m)
					add("%splaintext         %s", head, describeMessage(m))
					head = strings.Repeat(" ", len(head))
				}
			default:
				add("%splaintext         %s: %s", head, rec.Type, describe(rec))
			}
			continue
		}

		if prot == nil {
			if prot, err = tls13.ProtectorFor(suite, hsSecret); err != nil {
				d.err = err
				return d
			}
			phase = "handshake keys"
		}
		seq := prot.Seq()
		typ, content, err := prot.Open(rec)
		if err != nil {
			add("%s%s #%d  cannot be decrypted: %v", head, phase, seq, err)
			d.err = fmt.Errorf("record %d: %w", n, err)
			return d
		}
		where := fmt.Sprintf("%-14s #%-2d", phase, seq)
		switch typ {
		case record.Handshake:
			pending = append(pending, content...)
			msgs, rest := record.SplitMessages(pending)
			pending = append([]byte(nil), rest...)
			if len(msgs) == 0 {
				add("%s%s  handshake message continues (%d of its bytes so far)", head, where, len(content))
			}
			switchKeys := false
			for _, m := range msgs {
				d.msgs = append(d.msgs, m)
				line := add("%s%s  %s", head, where, describeMessage(m))
				head = strings.Repeat(" ", len(head))
				if m.Type == record.Finished && phase == "handshake keys" {
					d.finished = append(d.finished, finishedAt{len(d.msgs) - 1, line})
					switchKeys = true
				}
				if m.Type == record.KeyUpdate && phase == "application keys" {
					next, err := keysched.NextTrafficSecret(suite, apSecret)
					if err != nil {
						d.err = err
						return d
					}
					apSecret = next
					if prot, err = tls13.ProtectorFor(suite, apSecret); err != nil {
						d.err = err
						return d
					}
				}
			}
			if switchKeys {
				if len(pending) != 0 {
					d.err = errors.New("a handshake message spans the change to application keys")
					return d
				}
				if prot, err = tls13.ProtectorFor(suite, apSecret); err != nil {
					d.err = err
					return d
				}
				phase = "application keys"
			}
		case record.Alert:
			if a, err := record.ParseAlert(content); err == nil {
				add("%s%s  alert: %s %s", head, where, a.Level, a.Description)
			} else {
				add("%s%s  alert of %d bytes", head, where, len(content))
			}
		default:
			add("%s%s  %s, %d bytes: %s", head, where, typ, len(content), preview(content))
		}
	}
}

// preview quotes up to 100 bytes of application data.
func preview(b []byte) string {
	const max = 100
	if len(b) <= max {
		return fmt.Sprintf("%q", b)
	}
	return fmt.Sprintf("%q… (%d more bytes)", b[:max], len(b)-max)
}

// describeMessage names a handshake message and decodes the few whose
// contents are plain to read.
func describeMessage(m record.Message) string {
	base := fmt.Sprintf("%s (%d bytes)", m.Type, len(m.Body))
	switch m.Type {
	case record.ClientHello:
		if ch, err := handshake.ParseClientHello(m.Body); err == nil {
			return base + fmt.Sprintf(": server name %q, %d cipher suite(s)", ch.ServerName, len(ch.CipherSuites))
		}
	case record.ServerHello:
		if sh, err := handshake.ParseServerHello(m.Body); err == nil {
			s := base + ": " + handshake.CipherSuiteName(sh.CipherSuite)
			if sh.KeyShare != nil {
				s += ", key share " + handshake.GroupName(sh.KeyShare.Group)
			}
			return s
		}
	case record.EncryptedExtensions:
		if names, ok := extensionNames(m.Body); ok {
			return base + ": " + strings.Join(names, ", ")
		}
	case record.Certificate:
		if s, ok := certificateSummary(m.Body); ok {
			return base + ": " + s
		}
	case record.CertificateVerify:
		if len(m.Body) >= 4 {
			scheme := uint16(m.Body[0])<<8 | uint16(m.Body[1])
			return base + fmt.Sprintf(": %s, signature of %d bytes", handshake.SignatureSchemeName(scheme), int(m.Body[2])<<8|int(m.Body[3]))
		}
	case record.NewSessionTicket:
		if len(m.Body) >= 8 {
			lifetime := uint32(m.Body[0])<<24 | uint32(m.Body[1])<<16 | uint32(m.Body[2])<<8 | uint32(m.Body[3])
			return base + fmt.Sprintf(": valid for %d seconds", lifetime)
		}
	}
	return base
}

func extensionNames(body []byte) ([]string, bool) {
	if len(body) < 2 || int(body[0])<<8|int(body[1]) != len(body)-2 {
		return nil, false
	}
	rest := body[2:]
	var names []string
	for len(rest) >= 4 {
		t := uint16(rest[0])<<8 | uint16(rest[1])
		n := int(rest[2])<<8 | int(rest[3])
		if len(rest) < 4+n {
			return nil, false
		}
		names = append(names, handshake.ExtensionName(t))
		rest = rest[4+n:]
	}
	if len(names) == 0 {
		return []string{"no extensions"}, true
	}
	return names, len(rest) == 0
}

// certificateSummary counts the certificates and their sizes.
func certificateSummary(body []byte) (string, bool) {
	if len(body) < 4 {
		return "", false
	}
	ctx := int(body[0])
	if len(body) < 1+ctx+3 {
		return "", false
	}
	list := body[1+ctx:]
	total := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
	list = list[3:]
	if total != len(list) {
		return "", false
	}
	var sizes []string
	for len(list) >= 3 {
		n := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
		if len(list) < 3+n+2 {
			return "", false
		}
		sizes = append(sizes, fmt.Sprintf("%d bytes", n))
		extLen := int(list[3+n])<<8 | int(list[3+n+1])
		if len(list) < 3+n+2+extLen {
			return "", false
		}
		list = list[3+n+2+extLen:]
	}
	return fmt.Sprintf("%d certificate(s): %s", len(sizes), strings.Join(sizes, ", ")), true
}
