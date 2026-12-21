package tls13

import (
	"errors"

	"github.com/Vasant18/Envelope/certs"
	"github.com/Vasant18/Envelope/record"
)

// CertificateError is a peer's certificate chain that was refused: Err says
// why, Alert is what to send.
type CertificateError struct {
	Alert record.AlertDescription
	Err   error
}

func (e *CertificateError) Error() string { return e.Err.Error() }
func (e *CertificateError) Unwrap() error { return e.Err }

// certificateAlert maps a verification failure to the alert that names it.
func certificateAlert(err error) record.AlertDescription {
	var ve *certs.VerifyError
	if errors.As(err, &ve) {
		switch ve.Kind {
		case certs.Expired, certs.NotYetValid:
			return record.CertificateExpired
		case certs.UnknownAuthority:
			return record.UnknownCA
		}
	}
	return record.BadCertificate
}

func certificateFault(err error) error {
	return &CertificateError{Alert: certificateAlert(err), Err: err}
}
