package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// tlRowDiff compares two decrypted /tl plaintexts row by row. Bodies built
// from the SAME /fp document share row order, so the comparison is positional
// (remaining.md §11.70): -reference is the real browser's decrypted rows,
// -input ours. Writes row-diff.json and prints the count.
func tlRowDiff(input, reference, out string) error {
	load := func(path string) ([]json.RawMessage, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var rows []json.RawMessage
		if err = json.Unmarshal(raw, &rows); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return rows, nil
	}
	ours, err := load(input)
	if err != nil {
		return err
	}
	real, err := load(reference)
	if err != nil {
		return err
	}
	compact := func(row json.RawMessage) string {
		var b bytes.Buffer
		if json.Compact(&b, row) != nil {
			return string(row)
		}
		return b.String()
	}
	type diff struct {
		Row       int    `json:"row"`
		Reference string `json:"reference"`
		Ours      string `json:"ours"`
	}
	diffs := []diff{}
	for i := 0; i < len(real) || i < len(ours); i++ {
		var a, b string
		if i < len(real) {
			a = compact(real[i])
		}
		if i < len(ours) {
			b = compact(ours[i])
		}
		if a != b {
			diffs = append(diffs, diff{i, a, b})
		}
	}
	report := map[string]any{"reference_rows": len(real), "our_rows": len(ours),
		"differing_rows": len(diffs), "diffs": diffs}
	fmt.Printf("rows %d %d diff %d\n", len(real), len(ours), len(diffs))
	if out == "" {
		return nil
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "row-diff.json"), encoded, 0600)
}
