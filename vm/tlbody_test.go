package vm

import (
	"bytes"
	"testing"
)

// Layout observed live on j-1.2.904 (evidence/2026-10-19/live-chain/hook-run2):
// the SDK JSON.parses a 24-number array, uses [0:16] as the cipher key and
// [16:24] as the identifier; the /tl body is 0x00 0x02, the 8 identifier bytes,
// then EncryptLivePayload(key, iv, utf8(plaintext)). 19,612 plaintext bytes
// gave a 19,642-byte body.
func TestBuildTLBodyLayout(t *testing.T) {
	material := []byte{197, 126, 132, 108, 177, 4, 85, 131, 99, 228, 44, 66, 194, 162, 6, 6, 66, 122, 21, 73, 24, 204, 176, 0}
	iv := []byte{171, 222, 36, 32, 169, 87, 132, 73}
	plain := []byte(`["2:abc",[1],[null]]`)
	body, err := BuildTLBody(material, iv, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body[:2], []byte{0, 2}) {
		t.Errorf("prefix = %x", body[:2])
	}
	if !bytes.Equal(body[2:10], material[16:]) {
		t.Errorf("identifier = %x, want %x", body[2:10], material[16:])
	}
	enc, _ := EncryptLivePayload(material[:16], iv, plain)
	if !bytes.Equal(body[10:], enc) {
		t.Errorf("ciphertext differs from EncryptLivePayload")
	}
	// blocks = ceil(len/8) + 2 (IV block + length block)
	if want := 10 + 8*((len(plain)+7)/8+2); len(body) != want {
		t.Errorf("len = %d, want %d", len(body), want)
	}
}

func TestBuildTLBodyRejectsShortMaterial(t *testing.T) {
	if _, err := BuildTLBody(make([]byte, 23), make([]byte, 8), []byte("x")); err == nil {
		t.Fatal("expected error for 23-byte material")
	}
}
