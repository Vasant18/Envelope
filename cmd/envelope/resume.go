package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Vasant18/Envelope/handshake"
	"github.com/Vasant18/Envelope/tls13"
)

// runResume fetches a URL several times with one session cache: the first
// handshake is a full one, and the ones after it resume the session if the
// server hands out tickets. The table shows what each handshake cost.
func runResume(args []string) error {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	var o getOptions
	n := fs.Int("n", 3, "how many times to connect")
	fs.StringVar(&o.roots, "roots", "", "PEM file of the CAs to trust (default: the system's roots, or $SSL_CERT_FILE)")
	fs.BoolVar(&o.insecure, "k", false, "do not check the certificate chain or name")
	fs.DurationVar(&o.timeout, "timeout", 20*time.Second, "give up on a fetch after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *n < 2 || *n > 20 {
		return errors.New("usage: envelope resume [-n 3] [-k] [-roots ca.pem] https://host/path   (2 to 20 connections)")
	}
	return doResume(os.Stdout, fs.Arg(0), *n, o)
}

func doResume(w io.Writer, rawURL string, n int, o getOptions) error {
	o.cache = tls13.NewSessionCache()
	var got []tls13.ConnectionState
	o.onConn = func(st tls13.ConnectionState) { got = append(got, st) }
	fmt.Fprintf(w, "%-3s  %-8s  %-34s  %10s  %9s  %9s\n", "#", "kind", "suite / key exchange", "bytes in", "bytes out", "time")
	var full, resumed []tls13.ConnectionState
	for i := 1; i <= n; i++ {
		before := len(got)
		if err := doGet(io.Discard, io.Discard, rawURL, o); err != nil {
			return fmt.Errorf("connection %d: %w", i, err)
		}
		if len(got) != before+1 {
			return fmt.Errorf("connection %d: %d new connections, want 1", i, len(got)-before)
		}
		st := got[before]
		kind := "full"
		if st.Resumed {
			kind, resumed = "resumed", append(resumed, st)
		} else {
			full = append(full, st)
		}
		fmt.Fprintf(w, "%-3d  %-8s  %-34s  %10d  %9d  %9s\n", i, kind, shortSuite(st), st.HandshakeBytesIn, st.HandshakeBytesOut, st.HandshakeTime.Round(10*time.Microsecond))
	}
	if len(resumed) == 0 {
		fmt.Fprintln(w, "\nno connection resumed: the server sent no ticket, or would not accept it")
		return nil
	}
	f, r := mean(full), mean(resumed)
	fmt.Fprintf(w, "\na full handshake: %d bytes from the server, %d bytes sent, %s\n", f.in, f.out, f.time.Round(10*time.Microsecond))
	fmt.Fprintf(w, "a resumed one:    %d bytes from the server, %d bytes sent, %s\n", r.in, r.out, r.time.Round(10*time.Microsecond))
	if f.in > 0 {
		fmt.Fprintf(w, "resuming took %d%% fewer bytes from the server (no certificate chain, no signature to check)\n", 100*(f.in-r.in)/f.in)
	}
	return nil
}

// bareName drops the code in parentheses that the name tables add.
func bareName(s string) string { return strings.TrimSpace(strings.SplitN(s, " (", 2)[0]) }

func shortSuite(st tls13.ConnectionState) string {
	return strings.TrimPrefix(bareName(handshake.CipherSuiteName(st.CipherSuite)), "TLS_") + " / " + bareName(handshake.GroupName(st.Group))
}

type cost struct {
	in, out uint64
	time    time.Duration
}

func mean(list []tls13.ConnectionState) (c cost) {
	if len(list) == 0 {
		return
	}
	for _, st := range list {
		c.in += st.HandshakeBytesIn
		c.out += st.HandshakeBytesOut
		c.time += st.HandshakeTime
	}
	k := uint64(len(list))
	c.in, c.out, c.time = c.in/k, c.out/k, c.time/time.Duration(k)
	return
}
