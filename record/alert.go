package record

import "fmt"

// AlertLevel is the first byte of an alert. TLS 1.3 ignores it: severity is
// implied by the description.
type AlertLevel uint8

const (
	LevelWarning AlertLevel = 1
	LevelFatal   AlertLevel = 2
)

func (l AlertLevel) String() string {
	switch l {
	case LevelWarning:
		return "warning"
	case LevelFatal:
		return "fatal"
	}
	return fmt.Sprintf("level(%d)", uint8(l))
}

// AlertDescription is the second byte of an alert (RFC 8446, section 6).
type AlertDescription uint8

const (
	CloseNotify                  AlertDescription = 0
	UnexpectedMessage            AlertDescription = 10
	BadRecordMAC                 AlertDescription = 20
	RecordOverflow               AlertDescription = 22
	HandshakeFailure             AlertDescription = 40
	BadCertificate               AlertDescription = 42
	UnsupportedCertificate       AlertDescription = 43
	CertificateRevoked           AlertDescription = 44
	CertificateExpired           AlertDescription = 45
	CertificateUnknown           AlertDescription = 46
	IllegalParameter             AlertDescription = 47
	UnknownCA                    AlertDescription = 48
	AccessDenied                 AlertDescription = 49
	DecodeError                  AlertDescription = 50
	DecryptError                 AlertDescription = 51
	ProtocolVersion              AlertDescription = 70
	InsufficientSecurity         AlertDescription = 71
	InternalError                AlertDescription = 80
	InappropriateFallback        AlertDescription = 86
	UserCanceled                 AlertDescription = 90
	MissingExtension             AlertDescription = 109
	UnsupportedExtension         AlertDescription = 110
	UnrecognizedName             AlertDescription = 112
	BadCertificateStatusResponse AlertDescription = 113
	UnknownPSKIdentity           AlertDescription = 115
	CertificateRequired          AlertDescription = 116
	NoApplicationProtocol        AlertDescription = 120
)

var alertNames = map[AlertDescription]string{
	CloseNotify:                  "close_notify",
	UnexpectedMessage:            "unexpected_message",
	BadRecordMAC:                 "bad_record_mac",
	RecordOverflow:               "record_overflow",
	HandshakeFailure:             "handshake_failure",
	BadCertificate:               "bad_certificate",
	UnsupportedCertificate:       "unsupported_certificate",
	CertificateRevoked:           "certificate_revoked",
	CertificateExpired:           "certificate_expired",
	CertificateUnknown:           "certificate_unknown",
	IllegalParameter:             "illegal_parameter",
	UnknownCA:                    "unknown_ca",
	AccessDenied:                 "access_denied",
	DecodeError:                  "decode_error",
	DecryptError:                 "decrypt_error",
	ProtocolVersion:              "protocol_version",
	InsufficientSecurity:         "insufficient_security",
	InternalError:                "internal_error",
	InappropriateFallback:        "inappropriate_fallback",
	UserCanceled:                 "user_canceled",
	MissingExtension:             "missing_extension",
	UnsupportedExtension:         "unsupported_extension",
	UnrecognizedName:             "unrecognized_name",
	BadCertificateStatusResponse: "bad_certificate_status_response",
	UnknownPSKIdentity:           "unknown_psk_identity",
	CertificateRequired:          "certificate_required",
	NoApplicationProtocol:        "no_application_protocol",
}

func (d AlertDescription) String() string {
	if s, ok := alertNames[d]; ok {
		return s
	}
	return fmt.Sprintf("alert(%d)", uint8(d))
}

// Error is a protocol violation by the peer. Alert is what to send back
// before closing the connection.
type Error struct {
	Alert  AlertDescription
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("record: %s (alert %s)", e.Reason, e.Alert)
}

// AlertError is an alert received from the peer.
type AlertError struct {
	Level       AlertLevel
	Description AlertDescription
}

func (e *AlertError) Error() string {
	return fmt.Sprintf("tls: peer sent %s alert %s", e.Level, e.Description)
}

// Closure reports whether the alert only ends the connection. Every other
// alert is fatal in TLS 1.3, whatever its level byte says.
func (e *AlertError) Closure() bool {
	return e.Description == CloseNotify || e.Description == UserCanceled
}

// ParseAlert decodes an alert fragment, which is exactly two bytes.
func ParseAlert(frag []byte) (*AlertError, error) {
	if len(frag) != 2 {
		return nil, &Error{DecodeError, fmt.Sprintf("alert of %d bytes, want 2", len(frag))}
	}
	return &AlertError{Level: AlertLevel(frag[0]), Description: AlertDescription(frag[1])}, nil
}

// MarshalAlert returns the two-byte alert fragment.
func MarshalAlert(level AlertLevel, d AlertDescription) []byte {
	return []byte{byte(level), byte(d)}
}
