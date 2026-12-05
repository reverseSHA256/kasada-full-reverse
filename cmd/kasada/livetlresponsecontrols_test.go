package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These are deliberately synthetic HTTP response controls. No request is sent,
// and a control that exercises reload is never labelled a captured acceptance.
func TestLiveTLResponseStatusAndReloadControls(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	capture := "evidence/2026-10-22/opcode-tlresp"
	if _, err := os.Stat(filepath.Join(capture, "ips.js")); os.IsNotExist(err) {
		t.Skip("capture unavailable")
	}
	original, err := os.ReadFile(filepath.Join(capture, "solve.json"))
	if err != nil {
		t.Fatal(err)
	}
	summaries := []map[string]any{}
	for _, test := range []struct {
		name           string
		status         int
		body           string
		wantReloadRead bool
	}{
		{"200-json-reload-control", 200, `{"reload":true}`, false},
		{"403-empty-control", 403, "", false},
		{"403-json-reload-control", 403, `{"reload":true}`, false},
		{"500-json-reload-control", 500, `{"reload":true}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"ips.js", "fp.body", "cloudflare-trace.body"} {
				path, err := filepath.Abs(filepath.Join(capture, name))
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(path, filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			var report map[string]any
			if err = json.Unmarshal(original, &report); err != nil {
				t.Fatal(err)
			}
			for _, step := range report["steps"].([]any) {
				entry := step.(map[string]any)
				if entry["name"] == "tl" {
					entry["status"] = test.status
				}
			}
			if err = writeJSON(filepath.Join(dir, "solve.json"), report); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "tl.body"), []byte(test.body), 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "tl-headers.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join("evidence/2026-10-22/tl-response-diagnosis/controls", test.name)
			t.Setenv("LIVE_VM_REPLAY_XHR_RESPONSE", "1")
			if err = kasadaVMReplay(dir, "https://sso.secureserver.net/", "2026-10-22T16:32:03.428Z", out); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(out, "vm/run904-go.json"))
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Replay     []struct{ Error string } `json:"xhr_response_replay"`
				Keys       map[string][]int         `json:"xhr_response_key_reads"`
				Steps      int                      `json:"xhr_response_steps"`
				Retained   int                      `json:"xhr_response_steps_retained"`
				HostEvents []struct{ API string }   `json:"host_events"`
			}
			if err = json.Unmarshal(raw, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Replay) != 1 {
				t.Fatalf("replayed %d responses", len(result.Replay))
			}
			if result.Steps != result.Retained || result.Steps == 0 {
				t.Fatalf("incomplete response trace: %d of %d", result.Retained, result.Steps)
			}
			keys := result.Keys
			navigation := []string{}
			for _, event := range result.HostEvents {
				if strings.Contains(event.API, "reload") || strings.Contains(event.API, "location.assign") {
					navigation = append(navigation, event.API)
				}
			}
			summaries = append(summaries, map[string]any{"fixture": "synthetic offline response control; not a live acceptance", "name": test.name, "status": test.status, "body": test.body, "read_pcs": keys, "callback_error": result.Replay[0].Error, "navigation_events": navigation})
			if (len(keys["reload"]) > 0) != test.wantReloadRead {
				t.Fatalf("reload reads=%v; callback error=%s", keys, result.Replay[0].Error)
			}
			if len(keys["responseText"]) != 0 || result.Replay[0].Error != "" {
				t.Fatalf("unexpected response consumption or callback failure: %v", keys)
			}
		})
	}
	if err = writeJSON("evidence/2026-10-22/tl-response-diagnosis/controls/summary.json", summaries); err != nil {
		t.Fatal(err)
	}
}
