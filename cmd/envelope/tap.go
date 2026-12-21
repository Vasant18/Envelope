package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// runTap is a TCP relay that prints the TLS records passing through it in
// both directions. It does not take part in TLS: the client and server
// handshake with each other, and the tap only reads over their shoulders,
// the way a network observer would.
func runTap(args []string) error {
	fs := flag.NewFlagSet("tap", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:17701", "address to listen on")
	target := fs.String("target", "", "host:port to forward to (required)")
	save := fs.String("save", "", "write each connection's raw bytes to <prefix>-<n>-c2s.bin and <prefix>-<n>-s2c.bin")
	once := fs.Bool("once", false, "exit after the first connection ends")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("usage: envelope tap -target host:port [-listen addr] [-save prefix] [-once]")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "tap: %s -> %s\n", ln.Addr(), *target)
	return serveTap(ln, *target, &printer{w: os.Stdout}, *save, *once)
}

// serveTap accepts connections on ln and relays each to target.
func serveTap(ln net.Listener, target string, p *printer, savePrefix string, once bool) error {
	var wg sync.WaitGroup
	for id := 1; ; id++ {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tapConn(c, target, id, p, savePrefix)
		}(id)
		if once {
			wg.Wait()
			return nil
		}
	}
}

func tapConn(client net.Conn, target string, id int, p *printer, savePrefix string) {
	defer client.Close()
	server, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		p.linef("[%d] cannot reach %s: %v", id, target, err)
		return
	}
	defer server.Close()
	p.linef("[%d] connection from %s", id, client.RemoteAddr())

	var c2s, s2c io.WriteCloser
	if savePrefix != "" {
		if c2s, err = os.Create(fmt.Sprintf("%s-%d-c2s.bin", savePrefix, id)); err != nil {
			p.linef("[%d] cannot save: %v", id, err)
			return
		}
		defer c2s.Close()
		if s2c, err = os.Create(fmt.Sprintf("%s-%d-s2c.bin", savePrefix, id)); err != nil {
			p.linef("[%d] cannot save: %v", id, err)
			return
		}
		defer s2c.Close()
	}

	closeBoth := func() { client.Close(); server.Close() }
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		relay(client, server, fmt.Sprintf("[%d] c→s", id), p, c2s, closeBoth)
	}()
	go func() {
		defer wg.Done()
		relay(server, client, fmt.Sprintf("[%d] s→c", id), p, s2c, closeBoth)
	}()
	wg.Wait()
	p.linef("[%d] closed", id)
}

// relay copies src to dst while a second goroutine parses the same bytes as
// records. The parser always drains its pipe, so a parse failure never
// stalls the connection: the tap keeps relaying and just stops printing.
func relay(src, dst net.Conn, label string, p *printer, save io.Writer, closeBoth func()) {
	pr, pw := io.Pipe()
	done := make(chan *streamStats, 1)
	go func() {
		st := p.stream(pr, label)
		io.Copy(io.Discard, pr)
		done <- st
	}()

	w := io.MultiWriter(dst, pw)
	if save != nil {
		w = io.MultiWriter(dst, pw, save)
	}
	_, err := io.Copy(w, src)
	pw.Close()
	st := <-done
	p.linef("%s  %s", label, st)

	if err != nil {
		closeBoth()
		return
	}
	if tc, ok := dst.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
}
