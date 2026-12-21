package keysched

import (
	"bytes"
	"testing"

	"github.com/Vasant18/Envelope/internal/rfc8448"
)

func loadTrace(t testing.TB) *rfc8448.Trace {
	t.Helper()
	tr, err := rfc8448.Load()
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func eq(t *testing.T, what string, got []byte, want rfc8448.Hex) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s:\n got  %x\n want %x", what, got, []byte(want))
	}
}

func TestRFC8448SimpleHandshake(t *testing.T) {
	tr := loadTrace(t)
	suite := AES128GCMSHA256
	ch, sh := tr.ClientHello, tr.ServerHello
	ee, cert, cv := tr.EncryptedExtensions, tr.Certificate, tr.CertificateVerify
	sf, cf := tr.ServerFinished, tr.ClientFinished
	if len(ch) != 196 || len(sh) != 90 || len(ee) != 40 || len(cert) != 445 || len(cv) != 136 || len(sf) != 36 || len(cf) != 36 {
		t.Fatal("the extracted messages do not have the lengths the RFC gives")
	}

	// Early secret: HKDF-Extract of zeros, with a zero salt.
	sched := NewSchedule(suite, nil)
	eq(t, "early secret", sched.Secret(), tr.EarlySecret)

	// The label "derived" over the hash of nothing, from the RFC's own PRK.
	derived, err := DeriveSecret(suite, tr.DerivedForHandshake.PRK, "derived", EmptyHash(suite))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "derived (early secret)", derived, tr.DerivedForHandshake.Expanded)
	eq(t, "hash of nothing", EmptyHash(suite), tr.DerivedForHandshake.Hash)
	info, _ := hkdfLabel(32, "derived", EmptyHash(suite))
	eq(t, "derived info", info, tr.DerivedForHandshake.Info)

	// Handshake stage, with the transcript through the ServerHello.
	tx := NewTranscript(suite)
	tx.Add(ch)
	tx.Add(sh)
	eq(t, "transcript hash (ClientHello, ServerHello)", tx.Sum(), tr.ClientHandshakeTraffic.Hash)
	if err := sched.ExtractHandshake(tr.SharedSecret); err != nil {
		t.Fatal(err)
	}
	eq(t, "handshake secret", sched.Secret(), tr.HandshakeSecret)
	cHS, sHS, err := sched.HandshakeTraffic(tx.Sum())
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "client handshake traffic secret", cHS, tr.ClientHandshakeTraffic.Expanded)
	eq(t, "server handshake traffic secret", sHS, tr.ServerHandshakeTraffic.Expanded)
	for _, c := range []struct {
		name  string
		d     rfc8448.Derivation
		label string
	}{{"c hs traffic", tr.ClientHandshakeTraffic, "c hs traffic"}, {"s hs traffic", tr.ServerHandshakeTraffic, "s hs traffic"}} {
		info, _ := hkdfLabel(32, c.label, []byte(c.d.Hash))
		eq(t, c.name+" info", info, c.d.Info)
	}

	// Handshake traffic keys: a 16-byte key and a 12-byte IV from each secret.
	for _, c := range []struct {
		name   string
		secret []byte
		keys   rfc8448.Keys
	}{{"server", sHS, tr.ServerHandshakeKeys}, {"client", cHS, tr.ClientHandshakeKeys}} {
		key, iv, err := TrafficKeys(suite, c.secret)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, c.name+" handshake key", key, c.keys.Key)
		eq(t, c.name+" handshake iv", iv, c.keys.IV)
		keyInfo, _ := hkdfLabel(suite.KeyLen, "key", nil)
		ivInfo, _ := hkdfLabel(IVLen, "iv", nil)
		eq(t, c.name+" key info", keyInfo, c.keys.KeyInfo)
		eq(t, c.name+" iv info", ivInfo, c.keys.IVInfo)
	}

	// The server's Finished: a MAC over the transcript through CertificateVerify.
	tx.Add(ee)
	tx.Add(cert)
	tx.Add(cv)
	sfKey, err := FinishedKey(suite, sHS)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "server finished key", sfKey, tr.ServerFinishedCalc.FinishedKey)
	verify := FinishedVerifyData(suite, sfKey, tx.Sum())
	eq(t, "server verify_data", verify, tr.ServerFinishedCalc.VerifyData)
	eq(t, "the server Finished message", append([]byte{0x14, 0, 0, 0x20}, verify...), tr.ServerFinished)
	finInfo, _ := hkdfLabel(32, "finished", nil)
	eq(t, "finished info", finInfo, tr.ServerFinishedCalc.Info)

	// Master stage, with the transcript through the server's Finished.
	tx.Add(sf)
	eq(t, "transcript hash (through the server Finished)", tx.Sum(), tr.ClientApplicationTraffic.Hash)
	if err := sched.ExtractMaster(); err != nil {
		t.Fatal(err)
	}
	eq(t, "master secret", sched.Secret(), tr.MasterSecret)
	cAP, sAP, err := sched.ApplicationTraffic(tx.Sum())
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "client application traffic secret", cAP, tr.ClientApplicationTraffic.Expanded)
	eq(t, "server application traffic secret", sAP, tr.ServerApplicationTraffic.Expanded)
	exp, err := sched.ExporterMaster(tx.Sum())
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "exporter master secret", exp, tr.ExporterMaster.Expanded)
	for _, c := range []struct {
		name   string
		secret []byte
		keys   rfc8448.Keys
	}{{"server", sAP, tr.ServerApplicationKeys}, {"client", cAP, tr.ClientApplicationKeys}} {
		key, iv, err := TrafficKeys(suite, c.secret)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, c.name+" application key", key, c.keys.Key)
		eq(t, c.name+" application iv", iv, c.keys.IV)
	}

	// The client's Finished covers the same transcript, with the client's key.
	cfKey, err := FinishedKey(suite, cHS)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "client finished key", cfKey, tr.ClientFinishedCalc.FinishedKey)
	cVerify := FinishedVerifyData(suite, cfKey, tx.Sum())
	eq(t, "client verify_data", cVerify, tr.ClientFinishedCalc.VerifyData)
	eq(t, "the client Finished message", append([]byte{0x14, 0, 0, 0x20}, cVerify...), tr.ClientFinished)

	// Resumption: the transcript through the client's Finished.
	tx.Add(cf)
	eq(t, "transcript hash (through the client Finished)", tx.Sum(), tr.ResumptionMaster.Hash)
	res, err := sched.ResumptionMaster(tx.Sum())
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "resumption master secret", res, tr.ResumptionMaster.Expanded)
	psk, err := ResumptionPSK(suite, res, tr.ResumptionSecret.Hash)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "resumption pre-shared key", psk, tr.ResumptionSecret.Expanded)
	if !bytes.Equal(tr.ResumptionSecret.Hash, []byte{0, 0}) {
		t.Error("the ticket nonce in the RFC is not two zero bytes")
	}
}

func TestScheduleOrder(t *testing.T) {
	s := NewSchedule(AES128GCMSHA256, nil)
	h := make([]byte, 32)
	if _, _, err := s.HandshakeTraffic(h); err == nil {
		t.Error("handshake secrets before the handshake stage")
	}
	if err := s.ExtractMaster(); err == nil {
		t.Error("master before handshake")
	}
	if _, _, err := s.ApplicationTraffic(h); err == nil {
		t.Error("application secrets before the master stage")
	}
	if err := s.ExtractHandshake(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := s.ExtractHandshake(make([]byte, 32)); err == nil {
		t.Error("handshake stage entered twice")
	}
	if s.EarlySecret() != nil {
		t.Error("the early secret is still available after it was mixed away")
	}
	if _, err := s.ResumptionMaster(h); err == nil {
		t.Error("resumption master before the master stage")
	}
	if err := s.ExtractMaster(); err != nil {
		t.Fatal(err)
	}
	if err := s.ExtractMaster(); err == nil {
		t.Error("master stage entered twice")
	}
	if _, _, err := s.HandshakeTraffic(h); err == nil {
		t.Error("handshake secrets after the master stage")
	}
}

// The three suites differ in the hash and in the key length only.
func TestSuites(t *testing.T) {
	for _, c := range []struct {
		suite           Suite
		hashLen, keyLen int
	}{{AES128GCMSHA256, 32, 16}, {AES256GCMSHA384, 48, 32}, {CHACHA20POLY1305SHA256, 32, 32}} {
		s := NewSchedule(c.suite, nil)
		if len(s.Secret()) != c.hashLen || c.suite.HashLen() != c.hashLen {
			t.Errorf("%s: early secret of %d bytes", c.suite.Name, len(s.Secret()))
		}
		if err := s.ExtractHandshake(make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		tx := NewTranscript(c.suite)
		tx.Add([]byte("hello"))
		client, server, err := s.HandshakeTraffic(tx.Sum())
		if err != nil || len(client) != c.hashLen || len(server) != c.hashLen || bytes.Equal(client, server) {
			t.Fatalf("%s: traffic secrets %d and %d bytes (%v)", c.suite.Name, len(client), len(server), err)
		}
		key, iv, err := TrafficKeys(c.suite, client)
		if err != nil || len(key) != c.keyLen || len(iv) != 12 {
			t.Errorf("%s: key %d bytes, iv %d bytes (%v)", c.suite.Name, len(key), len(iv), err)
		}
		if got, ok := SuiteByID(c.suite.ID); !ok || got.Name != c.suite.Name {
			t.Errorf("SuiteByID(%#x)", c.suite.ID)
		}
	}
	if _, ok := SuiteByID(0x1304); ok {
		t.Error("an unsupported suite was found")
	}
}

func TestTranscriptSumDoesNotEndTheTranscript(t *testing.T) {
	tx := NewTranscript(AES128GCMSHA256)
	tx.Add([]byte("one"))
	first := tx.Sum()
	again := tx.Sum()
	tx.Add([]byte("two"))
	whole := NewTranscript(AES128GCMSHA256)
	whole.Add([]byte("onetwo"))
	if !bytes.Equal(first, again) || !bytes.Equal(tx.Sum(), whole.Sum()) || bytes.Equal(first, tx.Sum()) {
		t.Error("the running hash is not the hash of the concatenation")
	}
	// The messages are joined, not framed: only their bytes count.
	split := NewTranscript(AES128GCMSHA256)
	split.Add([]byte("o"))
	split.Add([]byte("netwo"))
	if !bytes.Equal(split.Sum(), whole.Sum()) {
		t.Error("splitting messages changed the hash")
	}
}

func TestNextTrafficSecretIsTheTrafficUpdLabel(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	got, err := NextTrafficSecret(AES128GCMSHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ExpandLabel(AES128GCMSHA256.Hash, secret, "traffic upd", nil, 32)
	if !bytes.Equal(got, want) || bytes.Equal(got, secret) {
		t.Error("next secret")
	}
	again, _ := NextTrafficSecret(AES128GCMSHA256, got)
	if bytes.Equal(again, got) {
		t.Error("the secret did not change on a second update")
	}
}

// A pre-shared key changes everything after it.
func TestPSKChangesTheEarlySecret(t *testing.T) {
	a := NewSchedule(AES128GCMSHA256, nil)
	b := NewSchedule(AES128GCMSHA256, bytes.Repeat([]byte{1}, 32))
	if bytes.Equal(a.Secret(), b.Secret()) {
		t.Error("early secret ignores the PSK")
	}
	a.ExtractHandshake(make([]byte, 32))
	b.ExtractHandshake(make([]byte, 32))
	if bytes.Equal(a.Secret(), b.Secret()) {
		t.Error("handshake secret ignores the PSK")
	}
}
