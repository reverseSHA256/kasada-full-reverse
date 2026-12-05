package main

// Research-only substitution of a browser plaintext into a Go acquisition.
// It uses the CURRENT run's witnessed material and IV, never a browser key.
// Rows 0 and 1 are opaque session values, not the HTTP ct header. Exact lookup
// in the decoded source establishes that both are server-delivered literals
// (remaining.md §11.51). Other session bindings still require attribution.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveTLTemplateOptions() (string, error) {
	path := os.Getenv("LIVE_TL_TEMPLATE")
	if path != "" && os.Getenv("LIVE_TL_CORRUPT") != "" {
		return "", fmt.Errorf("LIVE_TL_TEMPLATE and LIVE_TL_CORRUPT are separate experiments")
	}
	return path, nil
}

func liveTLTemplateRows(plain []byte) ([]json.RawMessage, error) {
	var rows []json.RawMessage
	if err := json.Unmarshal(plain, &rows); err != nil || len(rows) != 455 {
		return nil, fmt.Errorf("TL template requires a JSON array of 455 rows")
	}
	for i, row := range rows {
		if i < 2 {
			var value string
			if err := json.Unmarshal(row, &value); err != nil || value == "" {
				return nil, fmt.Errorf("TL session row %d must be a nonempty string", i)
			}
			continue
		}
		trimmed := bytes.TrimSpace(row)
		if len(trimmed) == 0 || (trimmed[0] != '[' && trimmed[0] != '{') {
			return nil, fmt.Errorf("TL fingerprint row %d must be an array or object", i)
		}
	}
	return rows, nil
}

// liveTLRebindTemplate preserves the reference fingerprint rows verbatim. Row
// positions beyond the two session roots have no cross-session correspondence;
// they must never be paired with the Go rows by their numeric positions.
func liveTLRebindTemplate(reference, current []byte) ([]byte, error) {
	rows, err := liveTLTemplateRows(reference)
	if err != nil {
		return nil, err
	}
	own, err := liveTLTemplateRows(current)
	if err != nil {
		return nil, fmt.Errorf("current plaintext: %w", err)
	}
	rows[0], rows[1] = own[0], own[1]
	var plain bytes.Buffer
	plain.WriteByte('[')
	for i, row := range rows {
		if i > 0 {
			plain.WriteByte(',')
		}
		plain.Write(row)
	}
	plain.WriteByte(']')
	return plain.Bytes(), nil
}

type liveTLRootLiteral struct {
	Row        int   `json:"row"`
	Length     int   `json:"utf16_length"`
	OperandPCs []int `json:"source_literal_operand_pcs"`
}

// This is source evidence, not a verdict about the server. A root must match
// the complete string selected by an actual tag/length/offset operand triple;
// mere presence somewhere in the string table is insufficient. Values stay in
// the existing private plaintext artifact; only locations are reported here.
func liveTLRootLiterals(plain []byte, program vm.Program, stringTag int64) ([]liveTLRootLiteral, error) {
	rows, err := liveTLTemplateRows(plain)
	if err != nil {
		return nil, err
	}
	var table []uint16
	if program.StringTable != nil {
		table = vm.UTF16Units(*program.StringTable)
	}
	result := make([]liveTLRootLiteral, 2)
	for row := range result {
		var value string
		if err := json.Unmarshal(rows[row], &value); err != nil {
			return nil, err
		}
		units := vm.UTF16Units(value)
		entry := liveTLRootLiteral{Row: row, Length: len(units), OperandPCs: []int{}}
		for pc := 0; pc+2 < len(program.Ints); pc++ {
			words := program.Ints[pc:]
			if words[0] != stringTag || words[1] != int64(len(units)) {
				continue
			}
			offset := words[2]
			if offset < 0 || offset > int64(len(table))-int64(len(units)) {
				continue
			}
			if vm.UTF16String(table[int(offset):int(offset)+len(units)]) == value {
				entry.OperandPCs = append(entry.OperandPCs, pc)
			}
		}
		result[row] = entry
	}
	return result, nil
}

// liveTLTemplateMaterial selects material by BOTH its identifier and a valid
// decryption of this run's body. A stale witness, duplicate conflicting keys,
// malformed framing or a non-row plaintext fails before anything is posted.
func liveTLTemplateMaterial(body, witness []byte) (material, iv, plain []byte, err error) {
	if len(body) <= 10 || !bytes.Equal(body[:2], vm.TLBodyPrefix) || (len(body)-10)%8 != 0 {
		return nil, nil, nil, fmt.Errorf("current TL body has invalid framing")
	}
	var report struct {
		Materials []struct {
			Hex string `json:"material_hex"`
		} `json:"tl_key_material"`
	}
	if err = json.Unmarshal(witness, &report); err != nil {
		return nil, nil, nil, fmt.Errorf("read current VM material witness: %w", err)
	}
	seen := map[string]bool{}
	matches := 0
	for _, candidate := range report.Materials {
		decoded, decodeErr := hex.DecodeString(candidate.Hex)
		if decodeErr != nil || len(decoded) != 24 || seen[string(decoded)] || !bytes.Equal(decoded[16:], body[2:10]) {
			continue
		}
		seen[string(decoded)] = true
		gotIV, gotPlain, decryptErr := vm.DecryptLivePayload(decoded[:16], body[10:])
		if decryptErr != nil {
			continue
		}
		if _, parseErr := liveTLTemplateRows(gotPlain); parseErr != nil {
			continue
		}
		matches++
		material, iv, plain = decoded, gotIV, gotPlain
	}
	if matches != 1 {
		return nil, nil, nil, fmt.Errorf("expected one witnessed material decrypting current TL rows, got %d", matches)
	}
	return material, iv, plain, nil
}

func liveTLApplyTemplate(body []byte, templatePath, out string) ([]byte, map[string]any, error) {
	reference, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, nil, err
	}
	witness, err := os.ReadFile(filepath.Join(out, "vm", "run904-go.json"))
	if err != nil {
		return nil, nil, err
	}
	material, iv, current, err := liveTLTemplateMaterial(body, witness)
	if err != nil {
		return nil, nil, err
	}
	plain, err := liveTLRebindTemplate(reference, current)
	if err != nil {
		return nil, nil, err
	}
	built, err := vm.BuildTLBody(material, iv, plain)
	if err != nil {
		return nil, nil, err
	}
	ivBack, plainBack, err := vm.DecryptLivePayload(material[:16], built[10:])
	if err != nil || !bytes.Equal(ivBack, iv) || !bytes.Equal(plainBack, plain) || !bytes.Equal(built[2:10], body[2:10]) {
		return nil, nil, fmt.Errorf("template body failed its local framing/cipher roundtrip")
	}
	meta := map[string]any{
		"name": "tl-template", "template": templatePath, "rows": 455,
		"session_rows_from_current_run": []int{0, 1}, "reference_fingerprint_rows_preserved": 453,
		"material_source": "current VM witness, matched by identifier and decryption",
		"iv_source":       "current VM body", "cipher_roundtrip": true,
		"original_body_bytes": len(body), "sent_body_bytes": len(built),
		"reference_plaintext_sha256": digest(reference), "original_plaintext_sha256": digest(current),
		"sent_plaintext_sha256": digest(plain), "sent_body_sha256": digest(built),
		"session_binding_completeness_established": false,
		"negative_result_conclusive":               false,
		"limitation":                               "Session roots are copied from this delivery. Other session-bound probe values have not all been attributed; reference session acceptance also needs independent verification. A rejected probe does not prove row completeness insufficient.",
	}
	var run struct {
		Roots []liveTLRootLiteral `json:"tl_session_roots"`
	}
	if err := json.Unmarshal(witness, &run); err != nil {
		return nil, nil, err
	}
	meta["session_root_source_literals"] = run.Roots
	meta["session_roots_source_literal_proven"] = len(run.Roots) == 2 &&
		run.Roots[0].Row == 0 && run.Roots[1].Row == 1 &&
		len(run.Roots[0].OperandPCs) > 0 && len(run.Roots[1].OperandPCs) > 0
	for name, data := range map[string][]byte{
		"tl-template-plaintext.json": plain, "tl-template-body.bin": built,
	} {
		if err := os.WriteFile(filepath.Join(out, name), data, 0600); err != nil {
			return nil, nil, err
		}
	}
	if err := writeJSON(filepath.Join(out, "tl-template.json"), meta); err != nil {
		return nil, nil, err
	}
	return built, meta, nil
}
