package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// tlCaptureCheck verifies the /tl body construction against a live hook log
// (chrome-devtools initScript capture of the /fp iframe: JSON.parse arrays,
// JSON.stringify, TextEncoder.encode, crypto.getRandomValues, XHR send). It
// finds the 24-number key-material array, the 8-byte IV, the stringified
// plaintext and the sent body, rebuilds the body with vm.BuildTLBody and
// reports whether it matches byte for byte. Also decrypts the captured body
// with the derived inverse as a second check.
func tlCaptureCheck(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var cap struct {
		Href string `json:"href"`
		Log  []struct {
			K   string          `json:"k"`
			Tag string          `json:"tag"`
			Len int             `json:"len"`
			V   json.RawMessage `json:"v"`
			S   string          `json:"s"`
			B64 string          `json:"b64"`
			URL string          `json:"url"`
			N   string          `json:"n"`
			Val string          `json:"v2"`
		} `json:"log"`
	}
	if err = json.Unmarshal(b, &cap); err != nil {
		return err
	}
	var material, iv, body []byte
	var plaintext string
	var sendIndex, stringifyIndex, materialIndex, ivIndex int
	for i, e := range cap.Log {
		switch {
		case e.K == "json-array" && e.Len == 24:
			material = material[:0]
			for _, f := range numbers(e.V) {
				material = append(material, byte(f))
			}
			materialIndex = i
		case e.K == "rand" && e.Len == 8:
			iv = iv[:0]
			for _, f := range numbers(e.V) {
				iv = append(iv, byte(f))
			}
			ivIndex = i
		case e.K == "json-stringify" && strings.HasPrefix(e.S, `["`):
			plaintext = e.S
			stringifyIndex = i
		case e.K == "send" && strings.HasSuffix(e.URL, "/tl"):
			body, err = base64.StdEncoding.DecodeString(e.B64)
			if err != nil {
				return err
			}
			sendIndex = i
		}
	}
	if material == nil || iv == nil || plaintext == "" || body == nil {
		return fmt.Errorf("capture lacks material/iv/plaintext/body (%d/%d/%d/%d)", len(material), len(iv), len(plaintext), len(body))
	}
	built, err := vm.BuildTLBody(material, iv, []byte(plaintext))
	if err != nil {
		return err
	}
	match := bytes.Equal(built, body)
	ivBack, plainBack, derr := vm.DecryptLivePayload(material[:16], body[10:])
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(out, "plaintext.json"), []byte(plaintext), 0600)
	_ = os.WriteFile(filepath.Join(out, "body.bin"), body, 0600)
	report := map[string]any{
		"href":                         cap.Href,
		"order":                        map[string]int{"material": materialIndex, "stringify": stringifyIndex, "iv": ivIndex, "send": sendIndex},
		"plaintext_len":                len(plaintext),
		"body_len":                     len(body),
		"built_len":                    len(built),
		"body_match":                   match,
		"prefix_hex":                   fmt.Sprintf("%x", body[:2]),
		"identifier_is_material_16_24": bytes.Equal(body[2:10], material[16:]),
		"decrypt_iv_match":             derr == nil && bytes.Equal(ivBack, iv),
		"decrypt_plaintext_match":      derr == nil && string(plainBack) == plaintext,
		"plaintext_sha256":             digest([]byte(plaintext)),
		"body_sha256":                  digest(body),
	}
	if derr != nil {
		report["decrypt_error"] = derr.Error()
	}
	if !match {
		n := 0
		for n < len(built) && n < len(body) && built[n] == body[n] {
			n++
		}
		report["first_difference"] = n
	}
	return writeJSON(filepath.Join(out, "tl-capture-check.json"), report)
}

func numbers(raw json.RawMessage) []float64 {
	var v []float64
	_ = json.Unmarshal(raw, &v)
	return v
}
