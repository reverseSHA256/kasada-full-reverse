package main

import (
	"encoding/json"
	"os"
)

// -mode pool-devices prints the device pool as JSON: what a caller must put
// on the wire for each device. The solve API (api/) reads it at start, so the
// user agents stay declared in one place (liveuseragent.go).
func poolDevices() error {
	type device struct {
		Index          int               `json:"index"`
		Tag            string            `json:"tag"`
		Name           string            `json:"name"`
		UserAgent      string            `json:"userAgent"`
		AcceptLanguage string            `json:"acceptLanguage"`
		ClientHints    map[string]string `json:"clientHints"`
		Mobile         bool              `json:"mobile"`
		// InMix: a random draw may pick this device (the API's "mix").
		InMix bool `json:"inMix"`
	}
	out := []device{}
	for i, d := range liveDevicePool {
		hints := kasadaClientHints(d.UAMajor)
		if d.Hints != nil {
			hints = d.Hints()
		}
		out = append(out, device{i, d.Tag, d.Name, d.UA, d.AcceptLanguage, hints, d.Mobile != nil, d.InMix})
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
