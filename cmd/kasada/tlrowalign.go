package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// tlRowAlign separates real targets from per-session noise using two real
// browser bodies from DIFFERENT /fp documents (different row orders).
// -input "ours1,ours2" are our replays of doc1 and doc2; -reference
// "chrome1,chrome2" the decrypted real bodies. Rows whose value is unique in
// both of our runs give the doc1->doc2 position map. For each mapped row:
// chrome_stable (chrome1 == chrome2) and ours_matches (ours == chrome).
// A stable Chrome value we do not match is a real target; an unstable one is
// session noise (random/timing). Writes row-align.json.
func tlRowAlign(input, reference, out string) error {
	load := func(path string) ([]string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var rows []json.RawMessage
		if err = json.Unmarshal(raw, &rows); err != nil {
			return nil, err
		}
		out := make([]string, len(rows))
		for i, r := range rows {
			var b bytes.Buffer
			_ = json.Compact(&b, r)
			out[i] = b.String()
		}
		return out, nil
	}
	in, ref := strings.Split(input, ","), strings.Split(reference, ",")
	if len(in) != 2 || len(ref) != 2 {
		return fmt.Errorf("want -input ours1,ours2 and -reference chrome1,chrome2")
	}
	o1, err := load(in[0])
	if err != nil {
		return err
	}
	o2, err := load(in[1])
	if err != nil {
		return err
	}
	c1, err := load(ref[0])
	if err != nil {
		return err
	}
	c2, err := load(ref[1])
	if err != nil {
		return err
	}
	count := func(rows []string) map[string][]int {
		m := map[string][]int{}
		for i, r := range rows {
			m[r] = append(m[r], i)
		}
		return m
	}
	m1, m2 := count(o1), count(o2)
	type row struct {
		Row1, Row2   int
		Chrome1      string `json:"chrome1"`
		Chrome2      string `json:"chrome2"`
		Ours         string `json:"ours"`
		ChromeStable bool   `json:"chrome_stable"`
		OursMatches  bool   `json:"ours_matches"`
	}
	rows := []row{}
	targets := 0
	for value, pos1 := range m1 {
		pos2 := m2[value]
		if len(pos1) != 1 || len(pos2) != 1 {
			continue
		}
		i, j := pos1[0], pos2[0]
		r := row{Row1: i, Row2: j, Chrome1: c1[i], Chrome2: c2[j], Ours: value,
			ChromeStable: c1[i] == c2[j], OursMatches: value == c1[i] && value == c2[j]}
		if r.ChromeStable && !r.OursMatches {
			targets++
		}
		rows = append(rows, r)
	}
	fmt.Printf("mapped %d rows; chrome-stable but ours differs: %d\n", len(rows), targets)
	for _, r := range rows {
		if r.ChromeStable && !r.OursMatches {
			fmt.Printf("  row1=%d row2=%d C=%.70s O=%.70s\n", r.Row1, r.Row2, r.Chrome1, r.Ours)
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	encoded, _ := json.MarshalIndent(rows, "", "  ")
	return os.WriteFile(filepath.Join(out, "row-align.json"), encoded, 0600)
}
