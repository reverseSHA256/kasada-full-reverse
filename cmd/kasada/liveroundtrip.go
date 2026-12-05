package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveReportRoundTrip passes one captured reporting.cdndex.io/error body
// ({"data":"<base64>"}) through Go both ways: DecodeReportPayload (atob, XOR
// every unit with omgtopkek) -> ParseJSONOrdered -> SerializeJSON ->
// EncodeReportPayload, then compares the rebuilt body with the captured bytes.
// The decoded plaintext goes to the private evidence directory only.
func liveReportRoundTrip(input, out string) error {
	body, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var in struct {
		Data string `json:"data"`
	}
	if err = json.Unmarshal(body, &in); err != nil {
		return err
	}
	plain, err := vm.DecodeReportPayload(in.Data, vm.ReportXORKey)
	if err != nil {
		return err
	}
	value, err := vm.ParseJSONOrdered(plain)
	if err != nil {
		return err
	}
	serialized, err := vm.SerializeJSON(value)
	if err != nil {
		return err
	}
	data, err := vm.EncodeReportPayload(serialized, vm.ReportXORKey)
	if err != nil {
		return err
	}
	rebuilt, err := vm.SerializeJSON(vm.JSONObject{{Name: "data", Value: data}})
	if err != nil {
		return err
	}
	keys := []string{}
	if o, ok := value.(vm.JSONObject); ok {
		for _, p := range o {
			keys = append(keys, p.Name)
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "report-plain.json"), []byte(plain), 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "report-roundtrip.json"), map[string]any{
		"input_sha256":        digest(body),
		"plain_len":           len(vm.UTF16Units(plain)),
		"top_level_keys":      keys,
		"reserialize_match":   serialized == plain,
		"body_bytes_match":    rebuilt == string(body),
		"rebuilt_body_sha256": digest([]byte(rebuilt)),
		"key":                 vm.ReportXORKey,
		"transform":           "btoa(XOR every UTF-16 unit, incl. unit 0)",
	})
}
