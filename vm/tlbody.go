package vm

import "fmt"

// TLBodyPrefix is the 2-byte version/type prefix observed on every live /tl
// body (j-1.2.522 era and j-1.2.904).
var TLBodyPrefix = []byte{0, 2}

// BuildTLBody assembles the POST /tl body from the 24-byte key material the
// SDK JSON.parses (key = [0:16], identifier = [16:24]), the 8 random IV bytes
// (crypto.getRandomValues) and the UTF-8 plaintext (JSON.stringify of the
// fingerprint rows). Observed live on j-1.2.904 and reproduced byte for byte
// (evidence/2026-10-19/live-chain/hook-run2, -mode tl-capture-check).
func BuildTLBody(material, iv, plaintext []byte) ([]byte, error) {
	if len(material) != 24 {
		return nil, fmt.Errorf("key material must be 24 bytes (16 key + 8 identifier), got %d", len(material))
	}
	enc, err := EncryptLivePayload(material[:16], iv, plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 10+len(enc))
	out = append(out, TLBodyPrefix...)
	out = append(out, material[16:24]...)
	return append(out, enc...), nil
}
