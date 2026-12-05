package vm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
)

type DigestAlgorithm string

const (
	SHA224Algorithm DigestAlgorithm = "sha224"
	SHA256Algorithm DigestAlgorithm = "sha256"
)

// SDKStringBytes preserves the bundled j-1.2.522 hash library's UTF-16
// conversion, observed at PCs 12383..12696 and 16327..16850. Every surrogate
// consumes the next unit, without checking that it is a low surrogate. A
// missing next unit contributes zero, matching charCodeAt(NaN) & 1023.
// Thus malformed UTF-16 deliberately differs from TextEncoder/Go UTF-8.
func SDKStringBytes(text string) []byte {
	units := UTF16Units(text)
	out := make([]byte, 0, len(units))
	for i := 0; i < len(units); i++ {
		c := uint32(units[i])
		switch {
		case c < 128:
			out = append(out, byte(c))
		case c < 2048:
			out = append(out, byte(192|c>>6), byte(128|c&63))
		case c < 55296 || c >= 57344:
			out = append(out, byte(224|c>>12), byte(128|(c>>6)&63), byte(128|c&63))
		default:
			i++
			var next uint32
			if i < len(units) {
				next = uint32(units[i])
			}
			c = 65536 + ((c&1023)<<10 | next&1023)
			out = append(out, byte(240|c>>18), byte(128|(c>>12)&63), byte(128|(c>>6)&63), byte(128|c&63))
		}
	}
	return out
}

func digestFactory(algorithm DigestAlgorithm) (func() hash.Hash, error) {
	switch algorithm {
	case SHA224Algorithm:
		return sha256.New224, nil
	case SHA256Algorithm:
		return sha256.New, nil
	}
	return nil, fmt.Errorf("unsupported digest algorithm %q", algorithm)
}

// SDKHashString ports the bundled hash's string input and hex output paths.
// The compression/padding primitives use Go's standard pure-Go implementation.
func SDKHashString(algorithm DigestAlgorithm, message string) (string, error) {
	newHash, err := digestFactory(algorithm)
	if err != nil {
		return "", err
	}
	h := newHash()
	_, _ = h.Write(SDKStringBytes(message))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SDKHMACString ports the observed bundled HMAC(key, message) operation. This
// primitive does not establish how any network header is produced or retrieved.
func SDKHMACString(algorithm DigestAlgorithm, key, message string) (string, error) {
	newHash, err := digestFactory(algorithm)
	if err != nil {
		return "", err
	}
	h := hmac.New(newHash, SDKStringBytes(key))
	_, _ = h.Write(SDKStringBytes(message))
	return hex.EncodeToString(h.Sum(nil)), nil
}
