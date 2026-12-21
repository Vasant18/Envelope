package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/record"
)

// runSniff decodes a ClientHello, from a saved record stream or from a
// client that connects to a listening port. The listener never completes a
// handshake: it reads the ClientHello, prints it, and answers with a fatal
// alert.
func runSniff(args []string) error {
	fs := flag.NewFlagSet("sniff", flag.ContinueOnError)
	listen := fs.String("listen", "", "address to wait on for a client, such as 127.0.0.1:17703")
	save := fs.String("save", "", "with -listen: write each ClientHello's record bytes to <prefix>-<n>.bin")
	once := fs.Bool("once", false, "with -listen: exit after the first connection")
	asHex := fs.Bool("hex", false, "the input file is hex text")
	timeout := fs.Duration("timeout", 10*time.Second, "with -listen: how long a client may take to send its ClientHello")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *listen != "" {
		if fs.NArg() != 0 {
			return errors.New("usage: envelope sniff -listen addr [-save prefix] [-once]")
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		defer ln.Close()
		fmt.Fprintf(os.Stderr, "sniff: waiting for a client on %s\n", ln.Addr())
		return serveSniff(ln, os.Stdout, *save, *once, *timeout)
	}

	if fs.NArg() != 1 {
		return errors.New("usage: envelope sniff [-hex] <file|->   or   envelope sniff -listen addr")
	}
	in, closeIn, err := openInput(fs.Arg(0), *asHex)
	if err != nil {
		return err
	}
	defer closeIn()
	hello, err := readClientHello(in)
	if err != nil {
		return err
	}
	return printClientHello(os.Stdout, hello)
}

// clientHelloRead is a ClientHello with how it arrived.
type clientHelloRead struct {
	hello   *handshake.ClientHello
	records int
	version uint16 // legacy version of the first record
	size    int    // ClientHello message size, header included
	raw     []byte // the record bytes consumed
}

// readClientHello reads the first handshake message from a record stream and
// decodes it as a ClientHello.
func readClientHello(in io.Reader) (*clientHelloRead, error) {
	var raw bytes.Buffer
	rd := record.NewReader(io.TeeReader(in, &raw))
	rd.Limit = record.MaxPlaintext
	mr := record.NewMessageReader(rd)
	msg, err := mr.Next()
	if err != nil {
		return nil, err
	}
	if msg.Type != record.ClientHello {
		return nil, &record.Error{Alert: record.UnexpectedMessage, Reason: fmt.Sprintf("first handshake message is %s, not a ClientHello", msg.Type)}
	}
	hello, err := handshake.ParseClientHello(msg.Body)
	if err != nil {
		return nil, err
	}
	out := &clientHelloRead{hello: hello, size: len(msg.Raw), raw: raw.Bytes()}
	// The records consumed are exactly the bytes read: the reader never reads ahead.
	out.records, out.version = countRecords(raw.Bytes())
	return out, nil
}

func countRecords(b []byte) (n int, firstVersion uint16) {
	for len(b) >= record.HeaderLen {
		if n == 0 {
			firstVersion = uint16(b[1])<<8 | uint16(b[2])
		}
		l := int(b[3])<<8 | int(b[4])
		if len(b) < record.HeaderLen+l {
			break
		}
		b = b[record.HeaderLen+l:]
		n++
	}
	return n, firstVersion
}

func serveSniff(ln net.Listener, out io.Writer, savePrefix string, once bool, timeout time.Duration) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for id := 1; ; id++ {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			defer c.Close()
			var buf bytes.Buffer
			sniffConn(c, id, &buf, savePrefix, timeout)
			mu.Lock()
			out.Write(buf.Bytes())
			mu.Unlock()
		}(id)
		if once {
			wg.Wait()
			return nil
		}
	}
}

func sniffConn(c net.Conn, id int, out *bytes.Buffer, savePrefix string, timeout time.Duration) {
	fmt.Fprintf(out, "connection %d from %s\n", id, c.RemoteAddr())
	c.SetDeadline(time.Now().Add(timeout))
	got, err := readClientHello(c)
	if err != nil {
		fmt.Fprintf(out, "  not a usable ClientHello: %v\n\n", err)
		var re *record.Error
		if errors.As(err, &re) {
			sendAlert(c, re.Alert)
		}
		return
	}
	if savePrefix != "" {
		name := fmt.Sprintf("%s-%d.bin", savePrefix, id)
		if err := os.WriteFile(name, got.raw, 0o644); err != nil {
			fmt.Fprintf(out, "  cannot save: %v\n", err)
		} else {
			fmt.Fprintf(out, "  saved %d bytes to %s\n", len(got.raw), name)
		}
	}
	printClientHelloRead(out, got)
	out.WriteString("\n")
	sendAlert(c, record.HandshakeFailure)
}

func sendAlert(c net.Conn, d record.AlertDescription) {
	record.NewWriter(c).Write(record.Alert, record.MarshalAlert(record.LevelFatal, d))
}

func printClientHello(w io.Writer, got *clientHelloRead) error {
	var buf bytes.Buffer
	printClientHelloRead(&buf, got)
	_, err := w.Write(buf.Bytes())
	return err
}

func printClientHelloRead(w *bytes.Buffer, got *clientHelloRead) {
	ch := got.hello
	rec := "records"
	if got.records == 1 {
		rec = "record"
	}
	fmt.Fprintf(w, "ClientHello, %d bytes in %d %s (record version %#04x)\n\n", got.size, got.records, rec, got.version)

	fmt.Fprintf(w, "  legacy_version   %s  (frozen at TLS 1.2; the versions it offers are in supported_versions)\n", handshake.VersionName(ch.LegacyVersion))
	fmt.Fprintf(w, "  random           %s\n", hex.EncodeToString(ch.Random[:]))
	if len(ch.SessionID) == 0 {
		fmt.Fprintf(w, "  session_id       none\n")
	} else {
		fmt.Fprintf(w, "  session_id       %s  (%d bytes; a compatibility value the server echoes)\n", hex.EncodeToString(ch.SessionID), len(ch.SessionID))
	}
	fmt.Fprintf(w, "  compression      %s\n", compressionNames(ch.CompressionMethods))

	fmt.Fprintf(w, "\n  cipher_suites    %d\n", len(ch.CipherSuites))
	for _, c := range ch.CipherSuites {
		fmt.Fprintf(w, "      %s\n", handshake.CipherSuiteName(c))
	}

	if ch.NoExtensions {
		fmt.Fprintf(w, "\n  extensions       none (the message ends after the compression methods)\n")
	} else {
		fmt.Fprintf(w, "\n  extensions       %d, in the order sent\n", len(ch.Extensions))
		for _, e := range ch.Extensions {
			lines := extensionSummary(ch, e)
			fmt.Fprintf(w, "      %-48s %s\n", handshake.ExtensionName(e.Type), lines[0])
			for _, l := range lines[1:] {
				fmt.Fprintf(w, "      %-48s %s\n", "", l)
			}
		}
	}

	ja4 := ch.JA4('t')
	ja3Text, ja3 := ch.JA3()
	fmt.Fprintf(w, "\n  fingerprints\n")
	fmt.Fprintf(w, "      JA4   %s\n", ja4)
	fmt.Fprintf(w, "      JA3   %s\n", ja3)
	fmt.Fprintf(w, "      JA3 text: %s\n", ja3Text)
}

func compressionNames(m []byte) string {
	var parts []string
	for _, c := range m {
		if c == 0 {
			parts = append(parts, "null")
		} else {
			parts = append(parts, fmt.Sprintf("method %d", c))
		}
	}
	return strings.Join(parts, ", ")
}

// names16 lists values by name: on one line when short, one per line when long.
func names16(vals []uint16, f func(uint16) string) []string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = f(v)
	}
	if len(parts) <= 4 {
		return []string{strings.Join(parts, ", ")}
	}
	return parts
}

// extensionSummary decodes what the client put in one extension. Anything
// taken from the network is printed quoted, so a hostile client cannot put
// terminal escape sequences on the screen.
func extensionSummary(ch *handshake.ClientHello, e handshake.Extension) []string {
	one := func(format string, args ...any) []string { return []string{fmt.Sprintf(format, args...)} }
	switch e.Type {
	case handshake.ExtServerName:
		if ch.ServerName == "" {
			return one("no host name")
		}
		return one("%q", ch.ServerName)
	case handshake.ExtSupportedVersions:
		return names16(ch.SupportedVersions, handshake.VersionName)
	case handshake.ExtSupportedGroups:
		return names16(ch.SupportedGroups, handshake.GroupName)
	case handshake.ExtSignatureAlgorithms:
		return names16(ch.SignatureAlgorithms, handshake.SignatureSchemeName)
	case handshake.ExtSignatureAlgorithmsCert:
		return names16(ch.SignatureAlgorithmsCert, handshake.SignatureSchemeName)
	case handshake.ExtKeyShare:
		if len(ch.KeyShares) == 0 {
			return one("none (asks the server to choose a group)")
		}
		parts := make([]string, len(ch.KeyShares))
		for i, k := range ch.KeyShares {
			parts[i] = fmt.Sprintf("%s, %d bytes", handshake.GroupName(k.Group), len(k.Data))
		}
		return parts
	case handshake.ExtALPN:
		parts := make([]string, len(ch.ALPN))
		for i, p := range ch.ALPN {
			parts[i] = fmt.Sprintf("%q", p)
		}
		return []string{strings.Join(parts, ", ")}
	case handshake.ExtECPointFormats:
		return one("%v", ch.ECPointFormats)
	case handshake.ExtPSKKeyExchangeModes:
		return one("%v (1 = psk_dhe_ke)", ch.PSKModes)
	case handshake.ExtPreSharedKey:
		return one("%d ticket(s) offered for resumption", len(ch.PSKIdentities))
	case handshake.ExtCompressCertificate:
		return one("algorithms %v (1 zlib, 2 brotli, 3 zstd)", ch.CompressCertificate)
	case handshake.ExtPadding:
		return one("%d bytes", ch.PaddingLen)
	case handshake.ExtRecordSizeLimit:
		return one("%d", ch.RecordSizeLimit)
	case handshake.ExtCookie:
		return one("%d bytes", len(ch.Cookie))
	}
	if len(e.Data) == 0 {
		return one("(empty)")
	}
	return one("%d bytes", len(e.Data))
}
