package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKasadaSavedTLResponseAudit(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	input := "evidence/2026-10-22/opcode-tlresp"
	if _, err := os.Stat(filepath.Join(input, "solve.json")); os.IsNotExist(err) {
		t.Skip("saved response unavailable")
	}
	out := t.TempDir()
	if err := kasadaTLResponseAudit(input, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "tl-header-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err = json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ct_nonempty", "tl_state_headers_valid", "tl_state_issued", "tl_reinterrogation_absent", "tl_response_matches_reference", "session_probe_observed"} {
		if report[key] != true {
			t.Fatalf("%s=%v", key, report[key])
		}
	}
	for _, key := range []string{"reload_observed", "reload_confirmed", "session_probe_passed", "historical_report_tl_response_matches_reference"} {
		if report[key] != false {
			t.Fatalf("%s=%v", key, report[key])
		}
	}
	if report["tl_response_body_bytes"] != float64(0) || report["tl_status"] != float64(200) || report["session_probe_status"] != float64(429) || report["network_requests"] != float64(0) {
		t.Fatal("saved wire observations were changed")
	}
	if strings.Contains(string(raw), `"x-kpsdk-ct"`) {
		t.Fatal("audit must not copy token values")
	}
}

func TestKasadaTLResponseAuditDoesNotInventProbeClassification(t *testing.T) {
	input, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "solve.json"), []byte(`{"steps":[{"name":"tl","status":200},{"name":"fp-recheck-signed","status":200,"response_len":404,"completion_document_observed":true}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "tl-headers.json"), []byte(`{"X-Kpsdk-Ct":["synthetic-token"],"X-Kpsdk-St":["1792686737328"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "tl.body"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := kasadaTLResponseAudit(input, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "tl-header-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err = json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report["tl_state_issued"] != true || report["session_probe_passed"] != false {
		t.Fatal("unmeasured challenge classification was treated as a passing probe")
	}
}
