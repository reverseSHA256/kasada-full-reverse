package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
)

// tlRowAttrib joins a LIVE904_ROWTRACE + LIVE904_WINDOW run (-input
// run904-go.json) with a row diff (-reference row-diff.json): for each
// differing row it lists the property/constant names read in the steps before
// the collector wrote the row. Output: <out>/row-attrib.json.
func tlRowAttrib(input, reference, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var run struct {
		RowTrace map[string]struct {
			Step      int `json:"step"`
			Collector *struct {
				Step  int    `json:"step"`
				Value string `json:"value"`
			} `json:"collector"`
		} `json:"row_trace"`
		Window []struct {
			Step  int `json:"step"`
			Reads []struct {
				Value any `json:"value"`
			} `json:"reads"`
		} `json:"step_window"`
	}
	if err = json.Unmarshal(raw, &run); err != nil {
		return err
	}
	diffRaw, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var diff struct {
		Diffs []struct {
			Row       int    `json:"row"`
			Reference string `json:"reference"`
			Ours      string `json:"ours"`
		} `json:"diffs"`
	}
	if err = json.Unmarshal(diffRaw, &diff); err != nil {
		return err
	}
	sort.Slice(run.Window, func(i, j int) bool { return run.Window[i].Step < run.Window[j].Step })
	name := regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]{2,40}$`)
	skip := map[string]bool{"apply": true, "length": true, "undefined": true, "object": true,
		"isArray": true, "Array": true, "true": true, "false": true, "null": true, "string": true,
		"number": true, "boolean": true, "function": true}
	type row struct {
		Row       int      `json:"row"`
		Step      int      `json:"step"`
		Reference string   `json:"reference"`
		Ours      string   `json:"ours"`
		Names     []string `json:"names_before"`
	}
	rows := []row{}
	for _, d := range diff.Diffs {
		t, ok := run.RowTrace[strconv.Itoa(d.Row)]
		if !ok {
			continue
		}
		step := t.Step
		if t.Collector != nil {
			step = t.Collector.Step
		}
		lo := sort.Search(len(run.Window), func(i int) bool { return run.Window[i].Step >= step-400 })
		names, seen := []string{}, map[string]bool{}
		for i := lo; i < len(run.Window) && run.Window[i].Step < step; i++ {
			for _, r := range run.Window[i].Reads {
				s, ok := r.Value.(string)
				if !ok || !name.MatchString(s) || skip[s] || seen[s] {
					continue
				}
				seen[s] = true
				names = append(names, s)
			}
		}
		rows = append(rows, row{d.Row, step, d.Reference, d.Ours, names})
		fmt.Printf("%d step=%d C=%.50s O=%.40s names=%v\n", d.Row, step, d.Reference, d.Ours, names)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "row-attrib.json"), encoded, 0600)
}
