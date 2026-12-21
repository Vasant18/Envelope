package tls13

import (
	"fmt"

	"github.com/Vasant18/Envelope/aead"
	"github.com/Vasant18/Envelope/keysched"
	"github.com/Vasant18/Envelope/record"
)

// HandshakeKeys is the state of the key schedule once the ServerHello has
// been exchanged: both sides now hold the same handshake traffic secrets.
type HandshakeKeys struct {
	Suite keysched.Suite

	// Schedule is at the handshake stage; the master stage follows once the
	// server's flight is in the transcript.
	Schedule *keysched.Schedule

	// Transcript holds the ClientHello and ServerHello, as sent. Later
	// handshake messages are added to it.
	Transcript *keysched.Transcript

	ClientSecret []byte // client_handshake_traffic_secret
	ServerSecret []byte // server_handshake_traffic_secret
}

// deriveHandshakeKeys runs the schedule from the shared secret through the
// handshake traffic secrets. clientHello and serverHello are the messages as
// sent, header included.
func deriveHandshakeKeys(suiteID uint16, sharedSecret, clientHello, serverHello []byte) (*HandshakeKeys, error) {
	suite, ok := keysched.SuiteByID(suiteID)
	if !ok {
		return nil, fmt.Errorf("tls13: cipher suite %#04x has no key schedule", suiteID)
	}
	tx := keysched.NewTranscript(suite)
	tx.Add(clientHello)
	return deriveHandshakeKeysFrom(suite, nil, sharedSecret, tx, serverHello)
}

// deriveHandshakeKeysFrom is the same from a transcript that already holds
// what came before the ServerHello: the ClientHello, or after a
// HelloRetryRequest the message_hash, the HelloRetryRequest and the second
// ClientHello.
func deriveHandshakeKeysFrom(suite keysched.Suite, psk, sharedSecret []byte, tx *keysched.Transcript, serverHello []byte) (*HandshakeKeys, error) {
	sched := keysched.NewSchedule(suite, psk)
	if err := sched.ExtractHandshake(sharedSecret); err != nil {
		return nil, err
	}
	tx.Add(serverHello)
	client, server, err := sched.HandshakeTraffic(tx.Sum())
	if err != nil {
		return nil, err
	}
	return &HandshakeKeys{Suite: suite, Schedule: sched, Transcript: tx, ClientSecret: client, ServerSecret: server}, nil
}

// HandshakeKeysFor derives the handshake keys from a shared secret and the
// two hello messages as sent. The client and the server call it on the same
// inputs and get the same secrets; it is exported to show that.
func HandshakeKeysFor(suiteID uint16, sharedSecret, clientHello, serverHello []byte) (*HandshakeKeys, error) {
	return deriveHandshakeKeys(suiteID, sharedSecret, clientHello, serverHello)
}

// logHandshakeKeys writes both handshake traffic secrets to a key log.
func logHandshakeKeys(log *keysched.KeyLog, clientRandom []byte, k *HandshakeKeys) error {
	if err := log.Log(keysched.LabelClientHandshake, clientRandom, k.ClientSecret); err != nil {
		return err
	}
	return log.Log(keysched.LabelServerHandshake, clientRandom, k.ServerSecret)
}

// ProtectorFor builds the record protector for a traffic secret: the key and IV
// from the schedule, the cipher of the suite, and the suite's limit on records
// per key.
func ProtectorFor(suite keysched.Suite, trafficSecret []byte) (*record.Protector, error) {
	key, iv, err := keysched.TrafficKeys(suite, trafficSecret)
	if err != nil {
		return nil, err
	}
	a, err := aead.New(suite.ID, key)
	if err != nil {
		return nil, err
	}
	return record.NewProtector(a, iv, aead.RecordLimit(suite.ID))
}

// Protectors returns the protectors for the two handshake traffic secrets:
// what the client sends, and what the server sends.
func (k *HandshakeKeys) Protectors() (client, server *record.Protector, err error) {
	if client, err = ProtectorFor(k.Suite, k.ClientSecret); err != nil {
		return nil, nil, err
	}
	if server, err = ProtectorFor(k.Suite, k.ServerSecret); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}
