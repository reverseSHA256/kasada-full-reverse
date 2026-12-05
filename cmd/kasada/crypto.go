package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func cryptoObservations(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var trace struct{ Observations []json.RawMessage }
	if err = json.Unmarshal(b, &trace); err != nil {
		return err
	}
	selected := []json.RawMessage{}
	for _, raw := range trace.Observations {
		var item struct{ Name string }
		if err = json.Unmarshal(raw, &item); err != nil {
			return err
		}
		if strings.Contains(item.Name, "hmac") || item.Name == "hash-api" {
			selected = append(selected, raw)
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "crypto-observations.json"), selected)
}
