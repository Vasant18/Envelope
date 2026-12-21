// Package rfc8448 holds the handshake of RFC 8448, section 3: a complete
// TLS 1.3 exchange, with its keys, messages, secrets and encrypted records
// printed. It is test data, copied from the RFC's text by extract.py; code
// that implements part of TLS 1.3 checks itself against it.
package rfc8448

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
)

//go:embed simple-1rtt.json
var raw []byte

//go:embed hrr.json
var hrrRaw []byte

//go:embed resumed.json
var resumedRaw []byte

// Hex is a byte string that reads from a hex string in JSON.
type Hex []byte

func (h *Hex) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

// Derivation is one HKDF-Expand-Label: the key, the transcript hash it was
// bound to, the encoded label (the HKDF info), and the output.
type Derivation struct {
	PRK      Hex `json:"prk"`
	Hash     Hex `json:"hash"`
	Info     Hex `json:"info"`
	Expanded Hex `json:"expanded"`
}

// Keys is a traffic key and IV with the info strings they were expanded with.
type Keys struct {
	PRK     Hex `json:"prk"`
	KeyInfo Hex `json:"key_info"`
	Key     Hex `json:"key"`
	IVInfo  Hex `json:"iv_info"`
	IV      Hex `json:"iv"`
}

// Finished is how a Finished message is made: its key and its content.
type Finished struct {
	BaseKey     Hex `json:"base_key"`
	Info        Hex `json:"info"`
	FinishedKey Hex `json:"finished_key"`
	VerifyData  Hex `json:"verify_data"`
}

// Trace is the handshake. Messages are handshake messages as sent, header
// included; Records are what went on the wire.
type Trace struct {
	ClientX25519Private Hex `json:"client_x25519_private"`
	ClientX25519Public  Hex `json:"client_x25519_public"`
	ServerX25519Private Hex `json:"server_x25519_private"`
	ServerX25519Public  Hex `json:"server_x25519_public"`
	SharedSecret        Hex `json:"shared_secret"`

	ClientHello         Hex `json:"client_hello"`
	ServerHello         Hex `json:"server_hello"`
	EncryptedExtensions Hex `json:"encrypted_extensions"`
	Certificate         Hex `json:"certificate"`
	CertificateVerify   Hex `json:"certificate_verify"`
	ServerFinished      Hex `json:"server_finished"`
	ClientFinished      Hex `json:"client_finished"`
	NewSessionTicket    Hex `json:"new_session_ticket"`

	EarlySecret     Hex `json:"early_secret"`
	HandshakeSecret Hex `json:"handshake_secret"`
	MasterSecret    Hex `json:"master_secret"`

	DerivedForHandshake      Derivation `json:"derived_for_handshake"`
	DerivedForMaster         Derivation `json:"derived_for_master"`
	ClientHandshakeTraffic   Derivation `json:"client_handshake_traffic"`
	ServerHandshakeTraffic   Derivation `json:"server_handshake_traffic"`
	ClientApplicationTraffic Derivation `json:"client_application_traffic"`
	ServerApplicationTraffic Derivation `json:"server_application_traffic"`
	ExporterMaster           Derivation `json:"exporter_master"`
	ResumptionMaster         Derivation `json:"resumption_master"`
	ResumptionSecret         Derivation `json:"resumption_secret"`

	ServerHandshakeKeys   Keys `json:"server_handshake_keys"`
	ClientHandshakeKeys   Keys `json:"client_handshake_keys"`
	ServerApplicationKeys Keys `json:"server_application_keys"`
	ClientApplicationKeys Keys `json:"client_application_keys"`

	ServerFinishedCalc Finished `json:"server_finished_calc"`
	ClientFinishedCalc Finished `json:"client_finished_calc"`

	ClientHelloRecord           Hex `json:"client_hello_record"`
	ServerHelloRecord           Hex `json:"server_hello_record"`
	ServerFlightPayload         Hex `json:"server_flight_payload"`
	ServerFlightRecord          Hex `json:"server_flight_record"`
	ClientFinishedRecord        Hex `json:"client_finished_record"`
	NewSessionTicketRecord      Hex `json:"new_session_ticket_record"`
	ClientApplicationData       Hex `json:"client_application_data"`
	ClientApplicationDataRecord Hex `json:"client_application_data_record"`
	ServerApplicationDataRecord Hex `json:"server_application_data_record"`
	ClientAlertRecord           Hex `json:"client_alert_record"`
	ServerAlertRecord           Hex `json:"server_alert_record"`
}

// Load decodes the trace.
func Load() (*Trace, error) {
	var t Trace
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// HRRTrace is RFC 8448, section 5: a handshake in which the client's first
// key share is for x25519 and the server asks for P-256 with a
// HelloRetryRequest that carries a cookie. Messages are handshake messages
// as sent, header included.
type HRRTrace struct {
	ClientX25519Private Hex `json:"client_x25519_private"`
	ClientX25519Public  Hex `json:"client_x25519_public"`
	ClientHello1        Hex `json:"client_hello_1"`
	HelloRetryRequest   Hex `json:"hello_retry_request"`
	ClientP256Private   Hex `json:"client_p256_private"`
	ClientP256Public    Hex `json:"client_p256_public"`
	ClientHello2        Hex `json:"client_hello_2"`
	ServerP256Private   Hex `json:"server_p256_private"`
	ServerP256Public    Hex `json:"server_p256_public"`
	ServerHello         Hex `json:"server_hello"`

	EarlySecret            Hex        `json:"early_secret"`
	HandshakeSecretIKM     Hex        `json:"handshake_secret_ikm"`
	HandshakeSecret        Hex        `json:"handshake_secret"`
	ClientHandshakeTraffic Derivation `json:"client_handshake_traffic"`
	ServerHandshakeTraffic Derivation `json:"server_handshake_traffic"`
}

// LoadHRR decodes the HelloRetryRequest trace.
func LoadHRR() (*HRRTrace, error) {
	var t HRRTrace
	if err := json.Unmarshal(hrrRaw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// ResumedTrace is RFC 8448, section 4: the handshake that resumes the one of
// section 3 with its session ticket. Messages are handshake messages as sent,
// header included. The ClientHello prefix is the hello without its binder
// list, which is what the binder is computed over.
type ResumedTrace struct {
	ClientX25519Private Hex `json:"client_x25519_private"`
	ClientX25519Public  Hex `json:"client_x25519_public"`
	PSK                 Hex `json:"psk"`
	EarlySecret         Hex `json:"early_secret"`

	ClientHelloPrefix Hex `json:"client_hello_prefix"`
	BinderHash        Hex `json:"binder_hash"`
	BinderPRK         Hex `json:"binder_prk"`
	BinderInfo        Hex `json:"binder_info"`
	BinderFinishedKey Hex `json:"binder_finished_key"`
	Binder            Hex `json:"binder"`
	ClientHello       Hex `json:"client_hello"`

	ServerX25519Private Hex `json:"server_x25519_private"`
	ServerX25519Public  Hex `json:"server_x25519_public"`
	ServerHello         Hex `json:"server_hello"`

	HandshakeSecretIKM Hex `json:"handshake_secret_ikm"`
	HandshakeSecret    Hex `json:"handshake_secret"`
	MasterSecret       Hex `json:"master_secret"`

	ClientHandshakeTraffic   Derivation `json:"client_handshake_traffic"`
	ServerHandshakeTraffic   Derivation `json:"server_handshake_traffic"`
	ClientApplicationTraffic Derivation `json:"client_application_traffic"`
	ServerApplicationTraffic Derivation `json:"server_application_traffic"`

	EncryptedExtensions Hex `json:"encrypted_extensions"`
	ServerFinished      Hex `json:"server_finished"`
	ServerHelloRecord   Hex `json:"server_hello_record"`
	ServerFlightPayload Hex `json:"server_flight_payload"`
	ServerFlightRecord  Hex `json:"server_flight_record"`
}

// LoadResumed decodes the resumed-handshake trace.
func LoadResumed() (*ResumedTrace, error) {
	var t ResumedTrace
	if err := json.Unmarshal(resumedRaw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
