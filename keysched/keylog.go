package keysched

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
)

// Labels of the key log format (NSS, as read by Wireshark) for TLS 1.3.
const (
	LabelClientEarlyTraffic = "CLIENT_EARLY_TRAFFIC_SECRET"
	LabelEarlyExporter      = "EARLY_EXPORTER_SECRET"
	LabelClientHandshake    = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
	LabelServerHandshake    = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
	LabelClientTraffic0     = "CLIENT_TRAFFIC_SECRET_0"
	LabelServerTraffic0     = "SERVER_TRAFFIC_SECRET_0"
	LabelExporter           = "EXPORTER_SECRET"
)

// KeyLog writes secrets in the format of the SSLKEYLOGFILE of browsers and
// OpenSSL: one line per secret, the label, the hex of the ClientHello
// random that names the connection, and the hex of the secret. A capture
// plus this file is enough for Wireshark to decrypt the connection.
//
// Whoever can read the file can read the traffic. A nil *KeyLog writes
// nothing, so code can log through it unconditionally.
type KeyLog struct {
	mu sync.Mutex
	w  io.Writer
}

func NewKeyLog(w io.Writer) *KeyLog { return &KeyLog{w: w} }

// OpenKeyLog opens path for appending, creating it readable by its owner only.
func OpenKeyLog(path string) (*KeyLog, io.Closer, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return NewKeyLog(f), f, nil
}

// Log writes one line. The whole line goes out in a single write, so lines
// from concurrent connections do not mix.
func (k *KeyLog) Log(label string, clientRandom, secret []byte) error {
	if k == nil || k.w == nil {
		return nil
	}
	if len(clientRandom) != 32 {
		return fmt.Errorf("keysched: client random of %d bytes, want 32", len(clientRandom))
	}
	line := label + " " + hex.EncodeToString(clientRandom) + " " + hex.EncodeToString(secret) + "\n"
	k.mu.Lock()
	defer k.mu.Unlock()
	_, err := io.WriteString(k.w, line)
	return err
}
