package main

// -mode tl-row-apis -input <run904-go.json> -reference <row-diff.json> -out <dir>
//
// Maps every DIFFERING /tl row to the browser API / property names its
// collector read just before writing it. Needs a run with LIVE904_ROWTRACE=461
// and a LIVE904_WINDOW covering the collectors. Output: row-apis.json and a
// readable row-apis.txt, so each differing row can be measured in real Chrome
// (live-chrome-oracle) instead of traced by hand.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var tlRowAPIName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_$.-]{2,40}$`)

var tlRowAPINoise = map[string]bool{"object": true, "true": true, "false": true, "undefined": true,
	"number": true, "string": true, "boolean": true, "function": true, "next": true, "done": true,
	"value": true, "prev": true, "sent": true, "abrupt": true, "return": true, "wrap": true, "mark": true,
	"resolve": true, "then": true, "catch": true, "call": true, "apply": true, "length": true, "push": true,
	"null": true, "end": true, "stop": true, "Array": true, "isArray": true, "prototype": true,
	"constructor": true, "delegate": true, "method": true, "arg": true, "rval": true, "complete": true,
	"finallyLoc": true, "catchLoc": true, "tryLoc": true, "afterLoc": true, "Symbol": true, "iterator": true}

func tlRowAPIs(input, reference, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var run struct {
		RowTrace map[string]struct {
			Step      int `json:"step"`
			Collector *struct {
				Step int `json:"step"`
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
			Row       int             `json:"row"`
			Reference json.RawMessage `json:"reference"`
			Ours      json.RawMessage `json:"ours"`
		} `json:"diffs"`
	}
	if err = json.Unmarshal(diffRaw, &diff); err != nil {
		return err
	}
	byStep := map[int][]string{}
	steps := make([]int, 0, len(run.Window))
	for _, s := range run.Window {
		names := []string{}
		for _, r := range s.Reads {
			if text, ok := r.Value.(string); ok && tlRowAPIName.MatchString(text) && !tlRowAPINoise[text] {
				names = append(names, text)
			}
		}
		if len(names) > 0 {
			byStep[s.Step] = names
			steps = append(steps, s.Step)
		}
	}
	sort.Ints(steps)
	type rowAPI struct {
		Row    int             `json:"row"`
		Step   int             `json:"collector_step"`
		Chrome json.RawMessage `json:"chrome"`
		Ours   json.RawMessage `json:"ours"`
		Names  []string        `json:"names"`
	}
	result := []rowAPI{}
	var text strings.Builder
	for _, d := range diff.Diffs {
		trace, ok := run.RowTrace[strconv.Itoa(d.Row)]
		if !ok {
			continue
		}
		at := trace.Step
		if trace.Collector != nil {
			at = trace.Collector.Step
		}
		// Names read in the 2,500 steps before the collector's write, most
		// recent last, deduplicated in order.
		lo := sort.SearchInts(steps, at-2500)
		hi := sort.SearchInts(steps, at+1)
		seen, names := map[string]bool{}, []string{}
		for _, s := range steps[lo:hi] {
			for _, n := range byStep[s] {
				if !seen[n] {
					seen[n] = true
					names = append(names, n)
				}
			}
		}
		if len(names) > 40 {
			names = names[len(names)-40:]
		}
		result = append(result, rowAPI{Row: d.Row, Step: at, Chrome: d.Reference, Ours: d.Ours, Names: names})
		short := func(m json.RawMessage) string {
			s := string(m)
			if len(s) > 70 {
				s = s[:70] + "…"
			}
			return s
		}
		fmt.Fprintf(&text, "#%d @%d\n  C=%s\n  O=%s\n  apis: %s\n\n", d.Row, at, short(d.Reference), short(d.Ours), strings.Join(names, " "))
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "row-apis.txt"), []byte(text.String()), 0600); err != nil {
		return err
	}
	fmt.Printf("mapped %d differing rows\n", len(result))
	return writeJSON(filepath.Join(out, "row-apis.json"), result)
}
