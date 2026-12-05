package main

// Detector telemetry decode.
//
// The one request the pure-Go fingerprint run actually sends is a POST to
// reporting.cdndex.io with a body of `{"data":"<base64>"}`. That had been
// filed as "the SDK's error report", which is wrong and was costing us the
// most direct evidence available: the body is the SDK's own ANTI-AUTOMATION
// TELEMETRY, a flat object of named checks, each carrying its result `r`, an
// error flag `e` and a boolean `b`. The program is reporting, in its own
// words, which of its probes it believes failed.
//
// Transform is the SDK's own: base64 -> XOR every UTF-16 unit with
// "omgtopkek" at `i % key.length`. (CLAUDE.md §6.1 recorded the first unit as
// unchanged; measured here, unit 0 IS keyed — `{` 0x7B ^ `o` 0x6F = 0x14 —
// so the note applied to the opposite direction and is corrected.)
//
// This reads the request log a run already wrote, so it decodes evidence
// rather than re-running the program.
import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const liveDetectorKey = "omgtopkek"

// liveDetectorDecode applies the SDK's XOR to the decoded base64 units.
func liveDetectorDecode(payload string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("base64: %w", err)
	}
	out := make([]rune, len(raw))
	for i, unit := range raw {
		out[i] = rune(unit ^ liveDetectorKey[i%len(liveDetectorKey)])
	}
	return string(out), nil
}

// liveDetectorCheck is one named probe in the report.
type liveDetectorCheck struct {
	Name   string   `json:"name"`
	Result string   `json:"result"`
	Error  any      `json:"error,omitempty"`
	Flags  []string `json:"flags"`
}

// liveDetectorFlags labels a check by what its own result says about it. These
// are the report's words, not our judgement: `e` is the SDK's error flag, and
// a result naming an Error, "n/a" or "unexpected" is the SDK saying the probe
// did not answer the way it expects of a browser.
// Only `e` is authoritative. The rest are heuristics on the result text and
// are reported separately, because reading them as failures was wrong twice:
//
//   - A check with `b:1` and NO `r` field at all (hsp, kbk, tnp, wse) is most
//     likely a PASS — the SDK fills `r` when it has something to report. The
//     first version of this tool flagged those four as "empty" failures.
//   - `esce` and `fsc` return TypeErrors that Chrome throws VERBATIM, measured
//     on the live /fp page. A thrown Error in the result is not by itself a
//     defect.
func liveDetectorFlags(result string, errField any, hasResult bool) []string {
	flags := []string{}
	if errField != nil {
		// The SDK's own error flag: this is the program saying the check failed.
		flags = append(flags, "SDK_ERROR_FLAG")
	}
	if !hasResult {
		flags = append(flags, "note:no_result_field_probably_pass")
		return flags
	}
	switch {
	case strings.Contains(result, "TypeError"), strings.Contains(result, "Error:"):
		flags = append(flags, "note:threw")
	}
	if strings.Contains(result, "n/a") {
		flags = append(flags, "note:not_available")
	}
	if strings.Contains(result, "unexpected") {
		flags = append(flags, "note:unexpected")
	}
	return flags
}

// liveDetectorTelemetry decodes the report from a run's go-requests-904.json
// and reports every check the SDK itself flagged.
func liveDetectorTelemetry(input, out string) error {
	if input == "" || out == "" {
		return fmt.Errorf("-input must be a run's go-requests-904.json and -out a directory")
	}
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	// Args are mixed types in the request log (xhr.open carries a bool), so they
	// are read as any and only the string ones are considered.
	var requests []struct {
		API  string `json:"api"`
		Args []any  `json:"args"`
	}
	if err = json.Unmarshal(source, &requests); err != nil {
		return err
	}
	payload := ""
	for _, request := range requests {
		if request.API != "xhr.send" || len(request.Args) == 0 {
			continue
		}
		body, ok := request.Args[0].(string)
		if !ok {
			continue
		}
		var wrapper struct {
			Data string `json:"data"`
		}
		if json.Unmarshal([]byte(body), &wrapper) == nil && wrapper.Data != "" {
			payload = wrapper.Data
		}
	}
	if payload == "" {
		return fmt.Errorf("no xhr.send body carrying a data field in %s", input)
	}
	text, err := liveDetectorDecode(payload)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "telemetry.json"), []byte(text), 0600); err != nil {
		return err
	}
	// The report is a flat object; each value is either a scalar envelope field
	// or a check object. Decoded with any so a shape change is visible rather
	// than dropped.
	var report map[string]json.RawMessage
	if err = json.Unmarshal([]byte(text), &report); err != nil {
		return fmt.Errorf("decoded body is not JSON (%d bytes): %w", len(text), err)
	}
	checks, flagged, scalars := []liveDetectorCheck{}, []liveDetectorCheck{}, map[string]any{}
	names := make([]string, 0, len(report))
	for name := range report {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var shaped struct {
			R any `json:"r"`
			E any `json:"e"`
			B any `json:"b"`
		}
		if json.Unmarshal(report[name], &shaped) != nil || shaped.R == nil && shaped.E == nil && shaped.B == nil {
			var scalar any
			_ = json.Unmarshal(report[name], &scalar)
			scalars[name] = scalar
			continue
		}
		result := ""
		if text, ok := shaped.R.(string); ok {
			result = text
		} else if shaped.R != nil {
			encoded, _ := json.Marshal(shaped.R)
			result = string(encoded)
		}
		check := liveDetectorCheck{Name: name, Result: result, Error: shaped.E,
			Flags: liveDetectorFlags(result, shaped.E, shaped.R != nil)}
		checks = append(checks, check)
		// Only the SDK's own error flag counts as flagged; notes are advisory.
		if shaped.E != nil {
			flagged = append(flagged, check)
		}
	}
	fmt.Printf("detector telemetry: %d bytes, %d checks, %d with the SDK's own error flag, %d scalar fields\n",
		len(text), len(checks), len(flagged), len(scalars))
	for _, check := range flagged {
		result := check.Result
		if len(result) > 96 {
			result = result[:96]
		}
		fmt.Printf("  FAIL %-6s %s\n", check.Name, result)
	}
	for _, check := range checks {
		if check.Error != nil || len(check.Flags) == 0 {
			continue
		}
		result := check.Result
		if len(result) > 72 {
			result = result[:72]
		}
		fmt.Printf("  note %-6s %-40s %s\n", check.Name, strings.Join(check.Flags, ","), result)
	}
	return writeJSON(filepath.Join(out, "detector-telemetry.json"), map[string]any{
		"source": input, "decoded_bytes": len(text),
		"checks": checks, "flagged": flagged, "scalar_fields": scalars,
		"transform": "base64 then XOR each unit with \"omgtopkek\" at i%9; unit 0 IS keyed",
		"limitation": "Flags are read off the SDK's OWN result strings (its `e` flag, a thrown " +
			"Error, \"n/a\", \"unexpected\", empty). A check with no flag is not thereby " +
			"browser-correct — only not self-reported as failing.",
	})
}
