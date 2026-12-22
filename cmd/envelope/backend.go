package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
)

// runBackend is a plain-HTTP server that says what it received. It is what to
// put behind envelope proxy to see the request after TLS has ended.
func runBackend(args []string) error {
	fs := flag.NewFlagSet("backend", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:17709", "address to listen on")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: envelope backend [-listen addr]")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "backend: plain HTTP on %s\n", ln.Addr())
	return http.Serve(ln, backendHandler(os.Stdout))
}

func backendHandler(log io.Writer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var b strings.Builder
		fmt.Fprintf(&b, "the backend received, in the clear:\n\n%s %s %s\nconnection from %s\nHost: %s\n", r.Method, r.URL.RequestURI(), r.Proto, r.RemoteAddr, r.Host)
		var keys []string
		for k := range r.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range r.Header[k] {
				fmt.Fprintf(&b, "%s: %s\n", k, v)
			}
		}
		fmt.Fprintf(&b, "\nbody (%d bytes): %q\n", len(body), body)
		for k, vs := range r.Trailer {
			for _, v := range vs {
				fmt.Fprintf(&b, "trailer %s: %s\n", k, v)
			}
		}
		fmt.Fprint(log, "[backend] "+strings.ReplaceAll(b.String(), "\n", "\n          ")+"\n")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, b.String())
	})
}
