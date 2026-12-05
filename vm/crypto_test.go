package vm

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// These hex strings are from original bundled functions in Chrome, not
// computed from the Go implementation. See browser-hmac-units evidence.
func TestSDKHMACOriginalVectors(t *testing.T) {
	bad := UTF16String([]uint16{0xd800})
	cases := []struct{ key, message, sha224, sha256 string }{
		{"", "", "5ce14f72894662213e2748d2a6ba234b74263910cedde2f5a9271524", "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"},
		{"key", "The quick brown fox jumps over the lazy dog", "88ff8b54675d39b8f72322e65ff945c52d96379988ada25639747e69", "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"},
		{"é", "😀", "497c8a5e54fca25cd75c736c1458910688c0f87c2b3fa4bf851a8b60", "88f99151f9019a4838378a5f6b2a021ed0990c3ede655c9b97b7c74c11e51dca"},
		{"😀", "é", "08bb9e6993f9e66763cb308fb7598799e6ac03607e1804aa426f02a7", "2710a226bd2da9d9766f502857cc231c2de5519d8c6308fa317109d62a5f4db7"},
		{strings.Repeat("a", 100), "long key", "8486758c1ccec3b563bca76bc994f8e96c0bcd4c5950fe4c7195ec31", "5d150d2f5fd9cef938b3be72c8fb41a0b5de3b2692baef138d32ecbfc56be0d2"},
		{bad, "x", "a0d2c0991939d46c50408efab053329f44993b68e7dca897f133b9b7", "518cc689b764fbce492b1946dd6cebbdcfd50a36994f059b081c3fec6bfbb7a5"},
		{"x", bad, "3c446773ed72963ffa872b3122b66b9d842c74cac70d0db986a0f2b8", "0a2b588ef93c5f1bae7f2af9cc3fc6f8c44f69a72672abeec47ee08dc1827ae7"},
		{"x", UTF16String([]uint16{0xdc00}), "3c446773ed72963ffa872b3122b66b9d842c74cac70d0db986a0f2b8", "0a2b588ef93c5f1bae7f2af9cc3fc6f8c44f69a72672abeec47ee08dc1827ae7"},
		{"x", bad + "A", "9b092332e71077ef854097db11cfb9a2b90b44b97cfca88b1277b417", "22882a154d5fc17c9acaf032571fa18a9f534d5459fc6c177bc6b684a6920d11"},
	}
	for i, c := range cases {
		for _, a := range []DigestAlgorithm{SHA224Algorithm, SHA256Algorithm} {
			want := c.sha256
			if a == SHA224Algorithm {
				want = c.sha224
			}
			got, err := SDKHMACString(a, c.key, c.message)
			if err != nil || got != want {
				t.Fatalf("case %d %s: %s (%v), expected original %s", i, a, got, err, want)
			}
		}
	}
	if _, err := SDKHMACString("unknown", "", ""); err == nil {
		t.Fatal("accepted unsupported algorithm")
	}
}

func TestSDKHashAndUTF16Conversion(t *testing.T) {
	for _, a := range []DigestAlgorithm{SHA224Algorithm, SHA256Algorithm} {
		want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		if a == SHA224Algorithm {
			want = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
		}
		got, err := SDKHashString(a, "abc")
		if err != nil || got != want {
			t.Fatalf("%s: %s %v", a, got, err)
		}
	}
	if _, err := SDKHashString("unknown", ""); err == nil {
		t.Fatal("accepted unsupported algorithm")
	}
	for _, c := range []struct {
		units []uint16
		want  []byte
	}{
		{[]uint16{0xd800}, []byte{240, 144, 128, 128}},
		{[]uint16{0xdc00}, []byte{240, 144, 128, 128}},
		{[]uint16{0xd800, 65}, []byte{240, 144, 129, 129}},
		{[]uint16{0xd83d, 0xde00}, []byte{240, 159, 152, 128}},
	} {
		if got := SDKStringBytes(UTF16String(c.units)); !bytes.Equal(got, c.want) {
			t.Fatalf("%x encoded %x, want observed %x", c.units, got, c.want)
		}
	}
}

func TestSDKHMACPrivateOriginalDifferential(t *testing.T) {
	b, err := os.ReadFile("../evidence/2026-10-15/deep/browser-hmac-units/crypto-observations.json")
	if os.IsNotExist(err) {
		t.Skip("private original execution fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var observations []struct {
		Name, Result, Error string
		Units               [][]uint16
	}
	if err = json.Unmarshal(b, &observations); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, o := range observations {
		if !strings.HasSuffix(o.Name, "-hmac") {
			continue
		}
		if len(o.Units) != 2 || o.Error != "" {
			t.Fatalf("incomplete original observation: %s", o.Name)
		}
		algorithm := DigestAlgorithm(strings.TrimSuffix(o.Name, "-hmac"))
		got, err := SDKHMACString(algorithm, UTF16String(o.Units[0]), UTF16String(o.Units[1]))
		if err != nil || got != o.Result {
			t.Fatalf("%s differs from original: %s %v", o.Name, got, err)
		}
		count++
	}
	if count != 18 {
		t.Fatalf("verified %d original vectors, expected 18", count)
	}
}
