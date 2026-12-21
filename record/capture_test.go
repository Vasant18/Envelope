package record

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The files in testdata/records are the raw bytes of three handshakes
// between OpenSSL 4.1's s_client and s_server, taken by `envelope tap`: the
// default TLS 1.3 handshake (which offers the hybrid X25519MLKEM768 key
// exchange), TLS 1.3 restricted to X25519, and TLS 1.2. Nothing in them is
// secret: the key shares are public and the rest is ciphertext.

func capture(t *testing.T, name string) []Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "testdata", "records", name))
	if err != nil {
		t.Fatal(err)
	}
	rd := NewReader(bytes.NewReader(b))
	var recs []Record
	var wire []byte
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s: record %d: %v", name, len(recs)+1, err)
		}
		recs = append(recs, rec)
		wire = append(wire, rec.Marshal()...)
	}
	if !bytes.Equal(wire, b) {
		t.Fatalf("%s: the records re-encode to different bytes", name)
	}
	return recs
}

func oneMessage(t *testing.T, rec Record) Message {
	t.Helper()
	msgs, rest := SplitMessages(rec.Fragment)
	if len(msgs) != 1 || len(rest) != 0 {
		t.Fatalf("record holds %d messages and %d bytes over", len(msgs), len(rest))
	}
	return msgs[0]
}

func TestCapturedTLS13(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		minClientHello, maxClient  int
		minServerHello, maxServers int
	}{
		{"openssl41-tls13-hybrid", 1400, 1700, 1100, 1300},
		{"openssl41-tls13-x25519", 200, 400, 80, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := capture(t, tc.name+"-client.bin")
			server := capture(t, tc.name+"-server.bin")

			// The client opens with a ClientHello, the only record that
			// carries the legacy 0x0301 version.
			if client[0].Type != Handshake || client[0].Version != VersionTLS10 {
				t.Fatalf("first client record: %v %#x", client[0].Type, client[0].Version)
			}
			ch := oneMessage(t, client[0])
			if ch.Type != ClientHello || len(ch.Body) < tc.minClientHello || len(ch.Body) > tc.maxClient {
				t.Fatalf("ClientHello of %d bytes", len(ch.Body))
			}

			// The server answers in the clear with a ServerHello.
			if server[0].Type != Handshake || server[0].Version != VersionTLS12 {
				t.Fatalf("first server record: %v %#x", server[0].Type, server[0].Version)
			}
			sh := oneMessage(t, server[0])
			if sh.Type != ServerHello || len(sh.Body) < tc.minServerHello || len(sh.Body) > tc.maxServers {
				t.Fatalf("ServerHello of %d bytes", len(sh.Body))
			}

			// After it: one dummy change_cipher_spec, then every record in
			// both directions is application_data. EncryptedExtensions,
			// Certificate, CertificateVerify, Finished, and the HTTP bytes
			// are all inside.
			for name, recs := range map[string][]Record{"client": client, "server": server} {
				if recs[1].Type != ChangeCipherSpec || !bytes.Equal(recs[1].Fragment, []byte{1}) {
					t.Fatalf("%s record 2: %v % x", name, recs[1].Type, recs[1].Fragment)
				}
				for i, rec := range recs[2:] {
					if rec.Version != VersionTLS12 {
						t.Errorf("%s record %d: version %#x", name, i+3, rec.Version)
					}
					// An alert would only show as type 21 if it were
					// plaintext; here it is protected like the rest.
					if rec.Type != ApplicationData {
						t.Errorf("%s record %d: type %v after the key change", name, i+3, rec.Type)
					}
					// One byte of inner content type and a 16-byte tag
					// are the least a protected record can hold.
					if len(rec.Fragment) < 17 {
						t.Errorf("%s record %d: only %d bytes", name, i+3, len(rec.Fragment))
					}
				}
			}

			// The sizes of the server's first protected records give the
			// handshake messages away: EncryptedExtensions, a Certificate
			// of about 360 bytes, CertificateVerify, Finished.
			sizes := []int{}
			for _, rec := range server[2:6] {
				sizes = append(sizes, len(rec.Fragment))
			}
			if sizes[1] != 382 || sizes[3] != 69 || sizes[2] < 90 || sizes[2] > 100 {
				t.Errorf("protected handshake record sizes %v", sizes)
			}
		})
	}
}

func TestCapturedHybridCostsKilobytes(t *testing.T) {
	size := func(name string) (ch, sh int) {
		c := capture(t, name+"-client.bin")
		s := capture(t, name+"-server.bin")
		return len(oneMessage(t, c[0]).Body), len(oneMessage(t, s[0]).Body)
	}
	hybridCH, hybridSH := size("openssl41-tls13-hybrid")
	plainCH, plainSH := size("openssl41-tls13-x25519")
	// ML-KEM-768 adds a 1184-byte public key to the ClientHello and a
	// 1088-byte ciphertext to the ServerHello.
	if d := hybridCH - plainCH; d < 1184 || d > 1400 {
		t.Errorf("ClientHello grew by %d bytes", d)
	}
	if d := hybridSH - plainSH; d != 1088 {
		t.Errorf("ServerHello grew by %d bytes, want 1088", d)
	}
}

func TestCapturedTLS12(t *testing.T) {
	client := capture(t, "openssl41-tls12-client.bin")
	server := capture(t, "openssl41-tls12-server.bin")

	var got []HandshakeType
	for _, rec := range server[:5] {
		if rec.Type != Handshake {
			t.Fatalf("record type %v before the key change", rec.Type)
		}
		got = append(got, oneMessage(t, rec).Type)
	}
	want := []HandshakeType{ServerHello, Certificate, ServerKeyExchange, ServerHelloDone, NewSessionTicket}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("server message %d is %v, want %v", i+1, got[i], want[i])
		}
	}
	if client[1].Type != Handshake || oneMessage(t, client[1]).Type != ClientKeyExchange {
		t.Fatal("the client's second record is not a ClientKeyExchange")
	}

	// TLS 1.2 sends the Finished as a handshake record under the new keys:
	// the record type does not change, the contents are ciphertext.
	last := server[len(server)-1]
	if last.Type != Alert || len(last.Fragment) <= 2 {
		t.Errorf("last server record %v of %d bytes; want an encrypted close_notify", last.Type, len(last.Fragment))
	}
	if _, err := ParseAlert(last.Fragment); err == nil {
		t.Error("an encrypted alert parsed as a plaintext one")
	}
}

// The message layer reads a real server's plaintext handshake and then meets
// the key change: in TLS 1.3 that is a one-byte change_cipher_spec followed
// by records that are not handshake records any more.
func TestMessageReaderOnACapturedServer(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "testdata", "records", "openssl41-tls13-x25519-server.bin"))
	if err != nil {
		t.Fatal(err)
	}
	mr := NewMessageReader(NewReader(bytes.NewReader(b)))
	mr.AllowCompatCCS = true
	m, err := mr.Next()
	if err != nil || m.Type != ServerHello {
		t.Fatalf("%v %v", m.Type, err)
	}
	if err := mr.AtBoundary(); err != nil {
		t.Fatal(err)
	}
	_, err = mr.Next()
	var e *Error
	if !errors.As(err, &e) || e.Alert != UnexpectedMessage {
		t.Fatalf("after the ServerHello: %v; the reader should stop at the first protected record", err)
	}
}

func TestMessageReaderOnACapturedTLS12Server(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "testdata", "records", "openssl41-tls12-server.bin"))
	if err != nil {
		t.Fatal(err)
	}
	mr := NewMessageReader(NewReader(bytes.NewReader(b)))
	var got []HandshakeType
	for len(got) < 5 {
		m, err := mr.Next()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m.Type)
	}
	if got[0] != ServerHello || got[4] != NewSessionTicket {
		t.Fatalf("%v", got)
	}
}
