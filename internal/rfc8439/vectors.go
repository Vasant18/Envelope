// Package rfc8439 holds the test vectors of RFC 8439 (ChaCha20 and Poly1305).
// It is test data, copied from the RFC's text by extract.py.
package rfc8439

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
)

//go:embed vectors.json
var raw []byte

// Hex is a byte string that reads from a hex string in JSON.
type Hex []byte

func (h *Hex) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

type Vectors struct {
	QuarterRound struct {
		In  []string `json:"in"`
		Out []string `json:"out"`
	} `json:"quarter_round"`

	// Block holds keystream blocks (appendix A.1).
	Block []struct {
		Key       Hex `json:"key"`
		Nonce     Hex `json:"nonce"`
		Counter   int `json:"counter"`
		Keystream Hex `json:"keystream"`
	} `json:"block"`

	// Encrypt holds ChaCha20 encryptions (appendix A.2).
	Encrypt []struct {
		Key        Hex `json:"key"`
		Nonce      Hex `json:"nonce"`
		Counter    int `json:"counter"`
		Plaintext  Hex `json:"plaintext"`
		Ciphertext Hex `json:"ciphertext"`
	} `json:"encrypt"`

	// Poly1305 holds one-time authenticator cases (appendix A.3). The key is r then s.
	Poly1305 []struct {
		Key  Hex `json:"key"`
		Text Hex `json:"text"`
		Tag  Hex `json:"tag"`
	} `json:"poly1305"`

	// PolyKey holds one-time key generation (appendix A.4): block 0 of ChaCha20.
	PolyKey []struct {
		Key     Hex `json:"key"`
		Nonce   Hex `json:"nonce"`
		PolyKey Hex `json:"poly_key"`
	} `json:"poly_key"`

	// AEAD is the example of section 2.8.2. The nonce is Constant then IV.
	AEAD struct {
		Plaintext  Hex `json:"plaintext"`
		AAD        Hex `json:"aad"`
		Key        Hex `json:"key"`
		IV         Hex `json:"iv"`
		Constant   Hex `json:"constant"`
		PolyKey    Hex `json:"poly_key"`
		Ciphertext Hex `json:"ciphertext"`
		Tag        Hex `json:"tag"`
	} `json:"aead"`

	// Decrypt is appendix A.5: a ciphertext, its tag and the plaintext it opens to.
	Decrypt struct {
		Key        Hex `json:"key"`
		Ciphertext Hex `json:"ciphertext"`
		Nonce      Hex `json:"nonce"`
		AAD        Hex `json:"aad"`
		Tag        Hex `json:"tag"`
		Plaintext  Hex `json:"plaintext"`
	} `json:"decrypt"`
}

// Load decodes the vectors.
func Load() (*Vectors, error) {
	var v Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return &v, nil
}
