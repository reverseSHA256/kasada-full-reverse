package vm

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Synthetic inputs and outputs from the unmodified recovered Function factory.
// Node and Frida QJS independently produced these 64 cases. There are no
// captured fingerprint fields, session keys or tokens in this fixture.
func TestLiveCipherOriginalVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/livecipher-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Cases []struct {
			Name                     string
			Key, IV, Message, Result []byte
			Error                    string
		}
	}
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Cases) != 64 {
		t.Fatalf("got %d original vectors, want 64", len(report.Cases))
	}
	for _, c := range report.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := EncryptLivePayload(c.Key, c.IV, c.Message)
			if c.Error != "" {
				if err == nil || "Error: "+err.Error() != c.Error {
					t.Fatalf("got error %v; original %q", err, c.Error)
				}
				return
			}
			if err != nil || !bytes.Equal(got, c.Result) {
				t.Fatalf("cipher differs from original: error=%v", err)
			}
			// Feed the independent original output into the derived inverse.
			iv, plain, err := DecryptLivePayload(c.Key, c.Result)
			if err != nil || !bytes.Equal(iv, c.IV) || !bytes.Equal(plain, c.Message) {
				t.Fatalf("inverse differs from original inputs: error=%v", err)
			}
		})
	}
}

func TestLiveCipherIndexPreservesNumberAddition(t *testing.T) {
	for _, c := range []struct {
		index    int
		previous int32
		count    int
		want     int
	}{
		{4, 2147483647, 5, 1},
		{0, -2147483648, 5, 2},
		{4, -1, 5, 3},
	} {
		if got := liveCipherIndex(c.index, c.previous, c.count); got != c.want {
			t.Fatalf("index got %d, want %d", got, c.want)
		}
	}
}

func TestLiveCipherRejectsMalformedCiphertext(t *testing.T) {
	key := make([]byte, 16)
	for _, size := range []int{0, 1, 8, 15, 17, 23} {
		if _, _, err := DecryptLivePayload(key, make([]byte, size)); err == nil {
			t.Fatalf("accepted ciphertext length %d", size)
		}
	}
	if _, _, err := DecryptLivePayload(nil, make([]byte, 16)); err == nil {
		t.Fatal("accepted invalid key")
	}
	words, _ := liveCipherKey(key)
	first := liveCipherBlock(words, [2]int32{}, false)
	for _, c := range []struct {
		block [2]int32
		want  string
	}{
		{[2]int32{1, 0}, "invalid length block"},
		{[2]int32{0, 9}, "length block disagrees"},
	} {
		ciphertext := make([]byte, 16)
		liveCipherWrite(ciphertext, 0, first)
		block := c.block
		block[0] ^= first[0]
		block[1] ^= first[1]
		liveCipherWrite(ciphertext, 1, liveCipherBlock(words, block, false))
		if _, _, err := DecryptLivePayload(key, ciphertext); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("got error %v, want %q", err, c.want)
		}
	}
}
