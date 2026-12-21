package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Vasant18/Envelope/internal/rfc8448"
	"github.com/Vasant18/Envelope/keysched"
)

// runSchedule replays the handshake of RFC 8448, section 3, through the key
// schedule one secret at a time, checking each against the value the RFC
// prints.
func runSchedule(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: envelope schedule")
	}
	return scheduleReplay(os.Stdout)
}

type replay struct {
	w      io.Writer
	failed int
}

func (r *replay) step(title string, got []byte, want rfc8448.Hex) {
	mark := "✓"
	if !bytes.Equal(got, want) {
		mark = "✗ the RFC has " + hex.EncodeToString(want)
		r.failed++
	}
	fmt.Fprintf(r.w, "%s\n    %s  %s\n", title, hex.EncodeToString(got), mark)
}

func (r *replay) note(format string, args ...any) { fmt.Fprintf(r.w, format+"\n", args...) }

func scheduleReplay(w io.Writer) error {
	tr, err := rfc8448.Load()
	if err != nil {
		return err
	}
	r := &replay{w: w}
	suite := keysched.AES128GCMSHA256
	r.note("RFC 8448, section 3, replayed through the key schedule. ✓ means the value equals the one the RFC prints.")
	r.note("Cipher suite %s: HKDF over %d-byte hashes.\n", suite.Name, suite.HashLen())

	sched := keysched.NewSchedule(suite, nil)
	r.step("1. Early secret = HKDF-Extract(salt 0, IKM 0)  (no pre-shared key, so zeros)", sched.Secret(), tr.EarlySecret)

	derived, err := keysched.DeriveSecret(suite, sched.Secret(), "derived", keysched.EmptyHash(suite))
	if err != nil {
		return err
	}
	r.step("2. derived = Derive-Secret(early, \"derived\", hash of nothing)", derived, tr.DerivedForHandshake.Expanded)

	tx := keysched.NewTranscript(suite)
	tx.Add(tr.ClientHello)
	tx.Add(tr.ServerHello)
	r.step("3. transcript hash of ClientHello and ServerHello", tx.Sum(), tr.ClientHandshakeTraffic.Hash)

	if err := sched.ExtractHandshake(tr.SharedSecret); err != nil {
		return err
	}
	r.step("4. Handshake secret = HKDF-Extract(salt derived, IKM the x25519 shared secret)", sched.Secret(), tr.HandshakeSecret)

	cHS, sHS, err := sched.HandshakeTraffic(tx.Sum())
	if err != nil {
		return err
	}
	r.step("5. client_handshake_traffic_secret = Derive-Secret(handshake, \"c hs traffic\", transcript)", cHS, tr.ClientHandshakeTraffic.Expanded)
	r.step("6. server_handshake_traffic_secret = Derive-Secret(handshake, \"s hs traffic\", transcript)", sHS, tr.ServerHandshakeTraffic.Expanded)

	key, iv, err := keysched.TrafficKeys(suite, sHS)
	if err != nil {
		return err
	}
	r.step("7. server handshake key = HKDF-Expand-Label(server secret, \"key\", \"\", 16)", key, tr.ServerHandshakeKeys.Key)
	r.step("8. server handshake IV = HKDF-Expand-Label(server secret, \"iv\", \"\", 12)", iv, tr.ServerHandshakeKeys.IV)

	tx.Add(tr.EncryptedExtensions)
	tx.Add(tr.Certificate)
	tx.Add(tr.CertificateVerify)
	sfKey, err := keysched.FinishedKey(suite, sHS)
	if err != nil {
		return err
	}
	r.step("9. server finished key = HKDF-Expand-Label(server secret, \"finished\", \"\", 32)", sfKey, tr.ServerFinishedCalc.FinishedKey)
	r.step("10. server Finished = HMAC(finished key, transcript through CertificateVerify)", keysched.FinishedVerifyData(suite, sfKey, tx.Sum()), tr.ServerFinishedCalc.VerifyData)

	tx.Add(tr.ServerFinished)
	r.step("11. transcript hash through the server's Finished", tx.Sum(), tr.ClientApplicationTraffic.Hash)
	masterDerived, err := keysched.DeriveSecret(suite, sched.Secret(), "derived", keysched.EmptyHash(suite))
	if err != nil {
		return err
	}
	r.step("12. derived = Derive-Secret(handshake, \"derived\", hash of nothing)", masterDerived, tr.DerivedForMaster.Expanded)
	if err := sched.ExtractMaster(); err != nil {
		return err
	}
	r.step("13. Master secret = HKDF-Extract(salt derived, IKM 0)  (nothing new is mixed in)", sched.Secret(), tr.MasterSecret)

	cAP, sAP, err := sched.ApplicationTraffic(tx.Sum())
	if err != nil {
		return err
	}
	r.step("14. client_application_traffic_secret_0 = Derive-Secret(master, \"c ap traffic\", transcript)", cAP, tr.ClientApplicationTraffic.Expanded)
	r.step("15. server_application_traffic_secret_0 = Derive-Secret(master, \"s ap traffic\", transcript)", sAP, tr.ServerApplicationTraffic.Expanded)
	key, iv, err = keysched.TrafficKeys(suite, sAP)
	if err != nil {
		return err
	}
	r.step("16. server application key", key, tr.ServerApplicationKeys.Key)
	r.step("17. server application IV", iv, tr.ServerApplicationKeys.IV)

	cfKey, err := keysched.FinishedKey(suite, cHS)
	if err != nil {
		return err
	}
	r.step("18. client Finished = HMAC(client finished key, transcript through the server's Finished)", keysched.FinishedVerifyData(suite, cfKey, tx.Sum()), tr.ClientFinishedCalc.VerifyData)

	tx.Add(tr.ClientFinished)
	res, err := sched.ResumptionMaster(tx.Sum())
	if err != nil {
		return err
	}
	r.step("19. resumption_master_secret = Derive-Secret(master, \"res master\", transcript through the client's Finished)", res, tr.ResumptionMaster.Expanded)

	if r.failed > 0 {
		return fmt.Errorf("schedule: %d values differ from RFC 8448", r.failed)
	}
	r.note("\nAll %d secrets, keys and MACs match the RFC.", 19)
	return nil
}
