package record

import (
	"bytes"
	"testing"
)

func TestAlertRoundTrip(t *testing.T) {
	b := MarshalAlert(LevelFatal, ProtocolVersion)
	if !bytes.Equal(b, []byte{2, 70}) {
		t.Fatalf("% x", b)
	}
	a, err := ParseAlert(b)
	if err != nil {
		t.Fatal(err)
	}
	if a.Level != LevelFatal || a.Description != ProtocolVersion || a.Closure() {
		t.Fatalf("%+v", a)
	}
	if a.Error() != "tls: peer sent fatal alert protocol_version" {
		t.Fatal(a.Error())
	}
}

func TestAlertMustBeTwoBytes(t *testing.T) {
	for _, n := range []int{0, 1, 3, 100} {
		_, err := ParseAlert(make([]byte, n))
		wantAlert(t, err, DecodeError)
	}
}

func TestOnlyTwoAlertsAreClosures(t *testing.T) {
	for d := range 256 {
		a := &AlertError{Level: LevelWarning, Description: AlertDescription(d)}
		want := d == 0 || d == 90
		if a.Closure() != want {
			t.Errorf("alert %d: Closure() = %v", d, a.Closure())
		}
	}
	// The level byte is ignored: a "warning" handshake_failure is still fatal.
	if (&AlertError{Level: LevelWarning, Description: HandshakeFailure}).Closure() {
		t.Error("warning-level handshake_failure treated as a closure")
	}
}

func TestAlertNames(t *testing.T) {
	cases := map[AlertDescription]string{
		0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
		40: "handshake_failure", 42: "bad_certificate", 48: "unknown_ca", 50: "decode_error",
		51: "decrypt_error", 70: "protocol_version", 80: "internal_error", 109: "missing_extension",
		116: "certificate_required", 120: "no_application_protocol", 200: "alert(200)",
	}
	for d, name := range cases {
		if d.String() != name {
			t.Errorf("%d is %q, want %q", uint8(d), d, name)
		}
	}
	if LevelWarning.String() != "warning" || LevelFatal.String() != "fatal" || AlertLevel(9).String() != "level(9)" {
		t.Error("level names")
	}
}
