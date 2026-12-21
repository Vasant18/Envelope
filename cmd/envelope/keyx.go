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
	"github.com/Vasant18/Envelope/tls13"
)

// runKeyx shows the key exchange: with no flags, both ends in one process;
// with -listen, the server's half for a real client.
func runKeyx(args []string) error {
	fs := flag.NewFlagSet("keyx", flag.ContinueOnError)
	listen := fs.String("listen", "", "address to wait on for a client, such as 127.0.0.1:17704")
	once := fs.Bool("once", false, "with -listen: exit after the first connection")
	groups := fs.String("groups", "x25519,p256", "with -listen: groups the server accepts, in order of preference")
	timeout := fs.Duration("timeout", 10*time.Second, "with -listen: how long a client may take to send its ClientHello")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: envelope keyx [-listen addr [-groups x25519,p256] [-once]]")
	}
	if *listen == "" {
		return keyxDemo(os.Stdout)
	}
	cfg := &tls13.ServerConfig{}
	for _, name := range strings.Split(*groups, ",") {
		switch strings.TrimSpace(name) {
		case "x25519":
			cfg.Groups = append(cfg.Groups, handshake.GroupX25519)
		case "p256":
			cfg.Groups = append(cfg.Groups, handshake.GroupSecp256r1)
		default:
			return fmt.Errorf("keyx: unknown group %q (want x25519 or p256)", name)
		}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "keyx: waiting for a client on %s\n", ln.Addr())
	return serveKeyx(ln, os.Stdout, cfg, *once, *timeout, 500*time.Millisecond)
}

func shortHex(b []byte) string {
	if len(b) <= 8 {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(b[:4]) + "…" + hex.EncodeToString(b[len(b)-4:])
}

func keyxDemo(w io.Writer) error {
	client, err := tls13.NewClient(tls13.ClientConfig{ServerName: "example.com"})
	if err != nil {
		return err
	}
	ch := client.Hello
	fmt.Fprintf(w, "== Client -> server: ClientHello ==\n")
	fmt.Fprintf(w, "  supported_versions  %s\n", names16(ch.SupportedVersions, handshake.VersionName)[0])
	fmt.Fprintf(w, "  supported_groups    %s\n", names16(ch.SupportedGroups, handshake.GroupName)[0])
	fmt.Fprintf(w, "  key_share           %s, A = %s\n", handshake.GroupName(ch.KeyShares[0].Group), hex.EncodeToString(ch.KeyShares[0].Data))
	fmt.Fprintf(w, "  The client keeps its private value a and sends only A.\n\n")

	neg, err := tls13.Negotiate(ch, &tls13.ServerConfig{})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "== Server -> client: ServerHello ==\n")
	fmt.Fprintf(w, "  cipher_suite        %s\n", handshake.CipherSuiteName(neg.Suite))
	fmt.Fprintf(w, "  supported_versions  %s\n", handshake.VersionName(neg.Hello.SelectedVersion))
	fmt.Fprintf(w, "  key_share           %s, B = %s\n", handshake.GroupName(neg.Group), hex.EncodeToString(neg.ServerShare))
	fmt.Fprintf(w, "  The server made its own private value b and sent only B.\n\n")

	kx, err := client.ProcessServerHello(neg.Hello)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "== Each side now computes the secret ==\n")
	fmt.Fprintf(w, "  server, from b and A   %s\n", hex.EncodeToString(neg.SharedSecret))
	fmt.Fprintf(w, "  client, from a and B   %s\n", hex.EncodeToString(kx.SharedSecret))
	fmt.Fprintf(w, "  equal: %v. Neither the secret nor a or b crossed the wire.\n\n", bytes.Equal(neg.SharedSecret, kx.SharedSecret))

	return nil
}

func serveKeyx(ln net.Listener, out io.Writer, cfg *tls13.ServerConfig, once bool, timeout, reactionWait time.Duration) error {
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
			keyxConn(c, id, &buf, cfg, timeout, reactionWait)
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

func keyxConn(c net.Conn, id int, out *bytes.Buffer, cfg *tls13.ServerConfig, timeout, reactionWait time.Duration) {
	fmt.Fprintf(out, "connection %d from %s\n", id, c.RemoteAddr())
	c.SetDeadline(time.Now().Add(timeout))
	ch, neg, err := tls13.ServeKeyExchange(c, cfg)
	if ch != nil {
		var shares []string
		for _, k := range ch.KeyShares {
			shares = append(shares, fmt.Sprintf("%s, %d-byte share", handshake.GroupName(k.Group), len(k.Data)))
		}
		fmt.Fprintf(out, "  client offered   %d cipher suites; groups %s\n", len(ch.CipherSuites), strings.Join(names16(ch.SupportedGroups, handshake.GroupName), ", "))
		if len(shares) == 0 {
			shares = []string{"none"}
		}
		fmt.Fprintf(out, "  client key shares %s\n", strings.Join(shares, "; "))
	}
	if err != nil {
		var re *record.Error
		var retry *tls13.RetryRequiredError
		switch {
		case errors.As(err, &re), errors.As(err, &retry):
			fmt.Fprintf(out, "  refused: %v\n  sent a fatal %s alert\n\n", err, tls13.AlertFor(err))
		default:
			fmt.Fprintf(out, "  no ServerHello: %v\n\n", err)
		}
		return
	}
	fmt.Fprintf(out, "  server chose     %s, %s\n", handshake.GroupName(neg.Group), handshake.CipherSuiteName(neg.Suite))
	fmt.Fprintf(out, "  A (client share) %s\n", hex.EncodeToString(neg.ClientShare))
	fmt.Fprintf(out, "  B (server share) %s\n", hex.EncodeToString(neg.ServerShare))
	fmt.Fprintf(out, "  shared secret    %s (%d bytes; only the ends are shown)\n", shortHex(neg.SharedSecret), len(neg.SharedSecret))

	c.SetReadDeadline(time.Now().Add(reactionWait))
	rec, err := record.NewReader(c).Read()
	switch {
	case err == nil && rec.Type == record.Alert:
		if a, perr := record.ParseAlert(rec.Fragment); perr == nil {
			fmt.Fprintf(out, "  client replied   %s alert %s: it did not accept the ServerHello\n\n", a.Level, a.Description)
		}
	case err == nil:
		fmt.Fprintf(out, "  client replied   a %s record of %d bytes: it accepted the ServerHello\n\n", rec.Type, len(rec.Fragment))
	case errors.Is(err, io.EOF):
		fmt.Fprintf(out, "  client hung up without an alert\n\n")
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			fmt.Fprintf(out, "  client said nothing for %v: no alert, so it accepted the ServerHello and waits for the rest\n\n", reactionWait)
		} else {
			fmt.Fprintf(out, "  client reply: %v\n\n", err)
		}
	}
}
