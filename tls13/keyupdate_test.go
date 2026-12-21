package tls13

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Envelope/aead"
	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// nextProtector is the protector for the traffic secret after this one.
func nextProtector(t *testing.T, suite keysched.Suite, secret []byte) (*record.Protector, []byte) {
	t.Helper()
	next, err := keysched.NextTrafficSecret(suite, secret)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ProtectorFor(suite, next)
	if err != nil {
		t.Fatal(err)
	}
	return p, next
}

// The server moves its write key: the KeyUpdate goes out under the old key,
// the next record under the key derived from the old secret with "traffic
// upd", and the numbering starts again.
func TestServerKeyUpdateOnTheWire(t *testing.T) {
	var log bytes.Buffer
	c, srv := established(t, &ServerConfig{KeyLog: newLog(&log)})
	suite := c.kx.Keys.Suite

	go func() {
		srv.Write([]byte("before"))
		srv.KeyUpdate(false)
		srv.Write([]byte("after"))
	}()
	rec, err := c.nextRecord()
	if err != nil || string(rec.Fragment) != "before" {
		t.Fatalf("%v %q", err, rec.Fragment)
	}
	rec, err = c.nextRecord()
	if err != nil || rec.Type != record.Handshake || !bytes.Equal(rec.Fragment, record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal()) {
		t.Fatalf("%v %+v", err, rec)
	}
	// The record after it opens under the new key and not the old.
	next, nextSecret := nextProtector(t, suite, c.serverSecret)
	raw, err := c.rd.Read()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.serverApp.Open(raw); err == nil {
		t.Fatal("the record after a KeyUpdate still opens under the old key")
	}
	typ, content, err := next.Open(raw)
	if err != nil || typ != record.ApplicationData || string(content) != "after" {
		t.Fatalf("%v %v %q", err, typ, content)
	}
	if !strings.Contains(log.String(), fmt.Sprintf("SERVER_TRAFFIC_SECRET_1 %x %x\n", srv.ConnectionState().ClientRandom, nextSecret)) {
		t.Errorf("the key log lacks the second server traffic secret:\n%s", log.String())
	}
}

// A peer that asks for an update gets one, and the keys of both directions
// move independently.
func TestUpdateRequestedByThePeer(t *testing.T) {
	c, srv := established(t, nil)
	suite := c.kx.Keys.Suite

	// The client sends KeyUpdate(update_requested), then data under its next key.
	clientNext, _ := nextProtector(t, suite, c.clientSecret)
	go func() {
		c.writer(c.clientApp).Write(record.Handshake, record.Message{Type: record.KeyUpdate, Body: []byte{1}}.Marshal())
		c.writer(clientNext).Write(record.ApplicationData, []byte("on the new key"))
	}()
	buf := make([]byte, 14)
	// The server reads on, and has to answer the request meanwhile: it writes
	// its KeyUpdate from inside Read, so the client must be reading.
	serverUpdate := make(chan record.Record, 1)
	go func() {
		rec, err := c.nextRecord()
		if err == nil {
			serverUpdate <- rec
		}
	}()
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "on the new key" {
		t.Fatalf("%q %v", buf, err)
	}
	rec := <-serverUpdate
	if rec.Type != record.Handshake || !bytes.Equal(rec.Fragment, record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal()) {
		t.Fatalf("the server answered with %+v", rec)
	}
	// Its answer was not a request, and its next record is on its next key.
	serverNext, _ := nextProtector(t, suite, c.serverSecret)
	go srv.Write([]byte("reply"))
	raw, err := c.rd.Read()
	if err != nil {
		t.Fatal(err)
	}
	if _, content, err := serverNext.Open(raw); err != nil || string(content) != "reply" {
		t.Fatalf("%v %q", err, content)
	}
}

// Faults in a KeyUpdate, and in what surrounds one.
func TestKeyUpdateFaults(t *testing.T) {
	ku := func(body ...byte) []byte { return record.Message{Type: record.KeyUpdate, Body: body}.Marshal() }
	cases := []struct {
		name string
		send func(c *rawClient)
		want record.AlertDescription
	}{
		{"a body of two bytes", func(c *rawClient) { c.writer(c.clientApp).Write(record.Handshake, ku(0, 0)) }, record.DecodeError},
		{"an empty body", func(c *rawClient) { c.writer(c.clientApp).Write(record.Handshake, ku()) }, record.DecodeError},
		{"a request that is neither 0 nor 1", func(c *rawClient) { c.writer(c.clientApp).Write(record.Handshake, ku(2)) }, record.IllegalParameter},
		{"another message after it in the record", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, append(ku(0), record.Message{Type: record.NewSessionTicket, Body: make([]byte, 20)}.Marshal()...))
		}, record.UnexpectedMessage},
		{"the start of another message after it", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, append(ku(0), 4, 0, 0))
		}, record.UnexpectedMessage},
		{"data on the old key after the update", func(c *rawClient) {
			c.writer(c.clientApp).Write(record.Handshake, ku(0))
			c.writer(c.clientApp).Write(record.ApplicationData, []byte("the old key"))
		}, record.BadRecordMAC},
		{"a flood of requests", func(c *rawClient) {
			suite := c.kx.Keys.Suite
			secret, prot := c.clientSecret, c.clientApp
			for i := 0; i < 30; i++ {
				w := c.writer(prot)
				if _, err := w.Write(record.Handshake, ku(0)); err != nil {
					return
				}
				prot, secret = func() (*record.Protector, []byte) {
					p, s := nextProtector(t, suite, secret)
					return p, s
				}()
			}
		}, record.UnexpectedMessage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, srv := established(t, nil)
			alert := make(chan *record.AlertError, 1)
			go func() {
				a, _ := c.alertFromServer()
				alert <- a
			}()
			go tc.send(c)
			var err error
			for err == nil {
				_, err = srv.Read(make([]byte, 16))
			}
			if d, ok := alertOf(err); !ok || d != tc.want {
				t.Fatalf("%v, want alert %s", err, tc.want)
			}
			if a := <-alert; a == nil || a.Description != tc.want {
				t.Errorf("the client received %+v", a)
			}
		})
	}
}

// A KeyUpdate split across two records is one message.
func TestKeyUpdateMayBeFragmented(t *testing.T) {
	c, srv := established(t, nil)
	suite := c.kx.Keys.Suite
	next, _ := nextProtector(t, suite, c.clientSecret)
	go func() {
		w := c.writer(c.clientApp)
		msg := record.Message{Type: record.KeyUpdate, Body: []byte{0}}.Marshal()
		w.Write(record.Handshake, msg[:2])
		w.Write(record.Handshake, msg[2:])
		c.writer(next).Write(record.ApplicationData, []byte("fine"))
	}()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "fine" {
		t.Fatalf("%q %v", buf, err)
	}
}

// The write key is replaced before the cipher's limit, with room for the
// KeyUpdate itself, and after the number of records the config asks for.
func TestTheWriteKeyIsReplacedAtTheLimitAndByConfig(t *testing.T) {
	t.Run("near the cipher's limit", func(t *testing.T) {
		c, srv := established(t, &ServerConfig{CipherSuites: []uint16{TLSAES128GCMSHA256}})
		srv.sealed = aead.RecordLimit(TLSAES128GCMSHA256) - 2
		written := make(chan struct{})
		go func() { srv.Write([]byte("last record under this key")); close(written) }()
		rec, err := c.nextRecord()
		if err != nil || rec.Type != record.Handshake || rec.Fragment[0] != byte(record.KeyUpdate) {
			t.Fatalf("the first record was %v %v, want a KeyUpdate", rec.Type, err)
		}
		next, _ := nextProtector(t, c.kx.Keys.Suite, c.serverSecret)
		raw, _ := c.rd.Read()
		if _, content, err := next.Open(raw); err != nil || string(content) != "last record under this key" {
			t.Fatalf("%v %q", err, content)
		}
		<-written
		srv.writeMu.Lock()
		counted := srv.sealed
		srv.writeMu.Unlock()
		if counted != 1 {
			t.Errorf("%d records counted under the new key", counted)
		}
	})
	t.Run("a cipher with no limit is left alone", func(t *testing.T) {
		c, srv := established(t, &ServerConfig{CipherSuites: []uint16{TLSCHACHA20POLY1305SHA256}})
		srv.sealed = 1 << 40
		go srv.Write([]byte("still the first key"))
		rec, err := c.nextRecord()
		if err != nil || rec.Type != record.ApplicationData {
			t.Fatalf("%v %v", rec.Type, err)
		}
	})
	t.Run("after a number of records", func(t *testing.T) {
		c, srv := established(t, &ServerConfig{KeyUpdateAfter: 3})
		go func() {
			for i := 0; i < 7; i++ {
				srv.Write([]byte{byte('a' + i)})
			}
		}()
		var kinds []string
		suite := c.kx.Keys.Suite
		prot, secret := c.serverApp, c.serverSecret
		for len(kinds) < 9 { // 7 records and 2 updates
			raw, err := c.rd.Read()
			if err != nil {
				t.Fatal(err)
			}
			typ, content, err := prot.Open(raw)
			if err != nil {
				t.Fatalf("record %d: %v", len(kinds), err)
			}
			if typ == record.Handshake {
				kinds = append(kinds, "update")
				prot, secret = nextProtector(t, suite, secret)
			} else {
				kinds = append(kinds, string(content))
			}
		}
		if got := strings.Join(kinds, " "); got != "a b c update d e f update g" {
			t.Errorf("%s", got)
		}
	})
}

// Our client and server, each replacing its write key every few records,
// exchange a lot of data: every update the sender makes, the receiver follows,
// and both key logs end with the same secrets.
func TestManyUpdatesBetweenOurClientAndServer(t *testing.T) {
	ca, ids := testPKI(t)
	for _, suite := range []uint16{TLSAES128GCMSHA256, TLSAES256GCMSHA384, TLSCHACHA20POLY1305SHA256} {
		t.Run(suiteName(suite), func(t *testing.T) {
			var clientLog, serverLog bytes.Buffer
			client, server, cerr, serr := tcpPair(t,
				&ServerConfig{Identity: ids[certs.ECDSAP256], CipherSuites: []uint16{suite}, KeyUpdateAfter: 4, KeyLog: newLog(&serverLog)},
				&ClientConfig{ServerName: "localhost", Roots: []*x509.Certificate{ca.Cert}, CipherSuites: []uint16{suite}, KeyUpdateAfter: 5, KeyLog: newLog(&clientLog)})
			if cerr != nil || serr != nil {
				t.Fatalf("%v %v", cerr, serr)
			}
			done := make(chan error, 2)
			echo := func(c *Conn) {
				buf := make([]byte, 100)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, err := c.Write(buf[:n]); err != nil {
							done <- err
							return
						}
					}
					if err != nil {
						if err == io.EOF {
							err = nil
						}
						done <- err
						return
					}
				}
			}
			go echo(server)
			for i := 0; i < 200; i++ {
				msg := []byte(fmt.Sprintf("message number %03d", i))
				if _, err := client.Write(msg); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("message %d came back as %q (%v)", i, got, err)
				}
			}
			client.CloseWrite()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			server.Close()

			lines := func(b *bytes.Buffer) []string {
				l := strings.Split(strings.TrimSpace(b.String()), "\n")
				sort.Strings(l)
				return l
			}
			cl, sl := lines(&clientLog), lines(&serverLog)
			if strings.Join(cl, "\n") != strings.Join(sl, "\n") {
				t.Errorf("the key logs differ:\nclient %d lines\nserver %d lines", len(cl), len(sl))
			}
			var clientGens, serverGens int
			for _, l := range cl {
				if strings.HasPrefix(l, "CLIENT_TRAFFIC_SECRET_") && !strings.HasPrefix(l, "CLIENT_TRAFFIC_SECRET_0") {
					clientGens++
				}
				if strings.HasPrefix(l, "SERVER_TRAFFIC_SECRET_") && !strings.HasPrefix(l, "SERVER_TRAFFIC_SECRET_0") {
					serverGens++
				}
			}
			if clientGens < 30 || serverGens < 40 {
				t.Errorf("only %d client and %d server key updates in 200 round trips", clientGens, serverGens)
			}
		})
	}
}

// Go's client follows our updates, and answers the ones we ask it for.
func TestGoClientFollowsOurKeyUpdates(t *testing.T) {
	ca, ids := testPKI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		raw.SetDeadline(time.Now().Add(20 * time.Second))
		srv := Server(raw, &ServerConfig{Identity: ids[certs.ECDSAP256], KeyUpdateAfter: 7})
		defer srv.Close()
		buf := make([]byte, 64)
		for i := 0; ; i++ {
			n, err := srv.Read(buf)
			if n > 0 {
				if i%3 == 0 {
					// Ask the client for an update too: it must answer, or the
					// next records could not be read.
					if err := srv.KeyUpdate(true); err != nil {
						serverDone <- err
						return
					}
				}
				if _, err := srv.Write(buf[:n]); err != nil {
					serverDone <- err
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					err = nil
				}
				serverDone <- err
				return
			}
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: rootPool(ca.Cert), ServerName: "localhost", MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < 60; i++ {
		msg := []byte(fmt.Sprintf("round trip %02d", i))
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("round trip %d: %q %v", i, got, err)
		}
	}
	conn.CloseWrite()
	io.ReadAll(conn)
	if err := <-serverDone; err != nil {
		t.Errorf("the server: %v", err)
	}
}

// OpenSSL's s_client asks for an update with K (and one without a request
// with k) in the middle of a conversation, then goes on; its key log has the
// later secrets, and they are ours.
func TestOpenSSLKeyUpdates(t *testing.T) {
	openssl := haveTool(t, "openssl")
	ca, ids := testPKI(t)
	dir := t.TempDir()
	if err := certs.WriteFiles(dir, ca, ids[certs.ECDSAP256]); err != nil {
		t.Fatal(err)
	}
	var serverLog bytes.Buffer
	addr, results := lineServer(t, &ServerConfig{Identity: ids[certs.ECDSAP256], KeyLog: newLog(&serverLog)})
	theirLog := dir + "/client.keys"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Without -quiet: the special command lines are only read then.
	cmd := exec.CommandContext(ctx, openssl, "s_client", "-connect", addr, "-servername", "localhost", "-CAfile", dir+"/ca.pem",
		"-verify_return_error", "-tls1_3", "-keylogfile", theirLog)
	// The lines go in one at a time: at the end of its input s_client hangs up
	// without waiting for the answers.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for _, line := range []string{"one", "K", "two", "k", "three", "K", "four", "bye"} {
			time.Sleep(150 * time.Millisecond)
			io.WriteString(stdin, line+"\n")
		}
		time.Sleep(300 * time.Millisecond)
		stdin.Close()
	}()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"echo: one", "echo: two", "echo: three", "echo: four"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("the output lacks %q after a key update:\n%s", want, out)
		}
	}
	if !strings.Contains(string(out), "KeyUpdate") && !strings.Contains(string(out), "Key update") && !strings.Contains(string(out), "key update") {
		t.Logf("(s_client did not mention a key update)")
	}
	if r := nextResult(t, results); r.err != nil {
		t.Errorf("the server: %v", r.err)
	}
	theirs, _ := os.ReadFile(theirLog)
	updates := 0
	for _, line := range strings.Split(strings.TrimSpace(serverLog.String()), "\n") {
		label := strings.Fields(line)[0]
		if strings.HasSuffix(label, "_0") || !strings.Contains(label, "TRAFFIC_SECRET_") || strings.HasPrefix(label, "CLIENT_HANDSHAKE") || strings.HasPrefix(label, "SERVER_HANDSHAKE") {
			continue
		}
		updates++
		if strings.Contains(string(theirs), label+" ") && !strings.Contains(string(theirs), line) {
			t.Errorf("OpenSSL logged a different secret for %s", label)
		}
	}
	if updates < 3 {
		t.Errorf("only %d key updates were logged by the server:\n%s\nOpenSSL's log:\n%s", updates, serverLog.String(), theirs)
	}
}
