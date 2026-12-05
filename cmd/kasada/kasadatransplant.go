package main

// LIVE_TL_TRANSPLANT: research probe (2026-10-26). Swaps real Chrome /tl rows
// into this session's own body before it is posted, re-encrypted with this
// session's key and IV. If Chrome's rows pass in our session, the server is
// judging row contents; if they fail, it is judging something else
// (transport, IP, timing, session). LIVE_TL_TRANSPLANT_MASK bisects the rows.
//
//	LIVE_TL_TRANSPLANT=<chrome decrypted.json>,<our VM on Chrome's doc decrypted.json>
//	LIVE_TL_TRANSPLANT_MASK=all | a-b[,c-d...]   (Chrome-order row indices)
//
// Row order is a function of the /fp document, so the live order and Chrome's
// order differ. Our VM run on Chrome's document gives Chrome's order with our
// values; matching those values against our live rows gives the permutation.
// Session-bound values (epoch-ms timestamps, UUIDs) always stay ours.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var kasadaSessionBound = regexp.MustCompile(`1[78]\d{11}|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}`)

// kasadaTransplantMask parses "all" or "a-b,c-d" into a membership test.
func kasadaTransplantMask(spec string) (func(int) bool, error) {
	if spec == "" || spec == "all" {
		return func(int) bool { return true }, nil
	}
	type span struct{ a, b int }
	spans := []span{}
	for _, part := range strings.Split(spec, ",") {
		lo, hi, found := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if found {
			if b, err = strconv.Atoi(hi); err != nil {
				return nil, err
			}
		}
		spans = append(spans, span{a, b})
	}
	return func(i int) bool {
		for _, s := range spans {
			if i >= s.a && i <= s.b {
				return true
			}
		}
		return false
	}, nil
}

func kasadaTransplantMaterial(vmDir string, identifier []byte) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(vmDir, "run904-go.json"))
	if err != nil {
		return nil, err
	}
	var run struct {
		Material []struct {
			MaterialHex string `json:"material_hex"`
		} `json:"tl_key_material"`
	}
	if err = json.Unmarshal(raw, &run); err != nil {
		return nil, err
	}
	for _, m := range run.Material {
		material, err := hex.DecodeString(m.MaterialHex)
		if err == nil && len(material) == 24 && bytes.Equal(material[16:], identifier) {
			return material, nil
		}
	}
	return nil, fmt.Errorf("no key material for identifier %x", identifier)
}

func kasadaTransplantJoin(rows []json.RawMessage) []byte {
	parts := make([][]byte, len(rows))
	for i, r := range rows {
		parts[i] = r
	}
	return append(append([]byte("["), bytes.Join(parts, []byte(","))...), ']')
}
