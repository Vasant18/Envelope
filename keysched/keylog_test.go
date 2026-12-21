package keysched

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestKeyLogLine(t *testing.T) {
	var buf bytes.Buffer
	log := NewKeyLog(&buf)
	random := bytes.Repeat([]byte{0xab}, 32)
	if err := log.Log(LabelServerHandshake, random, []byte{1, 2, 3, 0xff}); err != nil {
		t.Fatal(err)
	}
	want := "SERVER_HANDSHAKE_TRAFFIC_SECRET " + strings.Repeat("ab", 32) + " 010203ff\n"
	if buf.String() != want {
		t.Errorf("%q, want %q", buf.String(), want)
	}
}

func TestKeyLogLabels(t *testing.T) {
	for label, want := range map[string]string{
		LabelClientEarlyTraffic: "CLIENT_EARLY_TRAFFIC_SECRET", LabelEarlyExporter: "EARLY_EXPORTER_SECRET",
		LabelClientHandshake: "CLIENT_HANDSHAKE_TRAFFIC_SECRET", LabelServerHandshake: "SERVER_HANDSHAKE_TRAFFIC_SECRET",
		LabelClientTraffic0: "CLIENT_TRAFFIC_SECRET_0", LabelServerTraffic0: "SERVER_TRAFFIC_SECRET_0",
		LabelExporter: "EXPORTER_SECRET",
	} {
		if label != want {
			t.Errorf("%q, want %q", label, want)
		}
	}
}

func TestKeyLogNilAndBadInput(t *testing.T) {
	var none *KeyLog
	if err := none.Log(LabelExporter, make([]byte, 32), []byte{1}); err != nil {
		t.Errorf("a nil key log failed: %v", err)
	}
	if err := NewKeyLog(nil).Log(LabelExporter, make([]byte, 32), []byte{1}); err != nil {
		t.Errorf("a key log with no writer failed: %v", err)
	}
	var buf bytes.Buffer
	for _, n := range []int{0, 31, 33} {
		if err := NewKeyLog(&buf).Log(LabelExporter, make([]byte, n), []byte{1}); err == nil {
			t.Errorf("a client random of %d bytes was accepted", n)
		}
	}
	if buf.Len() != 0 {
		t.Error("a bad line was partly written")
	}
}

func TestKeyLogLinesFromManyConnectionsDoNotMix(t *testing.T) {
	var buf bytes.Buffer
	log := NewKeyLog(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			log.Log(LabelClientHandshake, bytes.Repeat([]byte{byte(i)}, 32), bytes.Repeat([]byte{byte(i)}, 48))
		}(i)
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 50 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		var label, random, secret string
		if n, err := fmt.Sscanf(l, "%s %s %s", &label, &random, &secret); n != 3 || err != nil || len(random) != 64 || len(secret) != 96 ||
			random[:2] != secret[:2] {
			t.Fatalf("a line is mixed: %q", l)
		}
	}
}

func TestOpenKeyLogAppendsWithOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.log")
	for i := 0; i < 2; i++ {
		log, closer, err := OpenKeyLog(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Log(LabelExporter, make([]byte, 32), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		closer.Close()
	}
	b, err := os.ReadFile(path)
	if err != nil || strings.Count(string(b), "\n") != 2 {
		t.Fatalf("%q %v", b, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
}
