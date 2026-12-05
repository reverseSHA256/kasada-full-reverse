package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

// Reclassify saved response evidence without replaying tokens, sending a
// request, or rewriting the historical acquisition report.
func kasadaTLResponseAudit(input, out string) error {
	raw, err := os.ReadFile(filepath.Join(input, "solve.json"))
	if err != nil {
		return err
	}
	var saved struct {
		TLMatches bool `json:"tl_response_matches_reference"`
		Steps     []struct {
			Name        string
			Status      int
			ResponseLen int   `json:"response_len"`
			Challenge   *bool `json:"looks_like_challenge"`
			Completion  *bool `json:"completion_document_observed"`
			Error       string
			ReadError   string `json:"response_read_error"`
		}
	}
	if err = json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	raw, err = os.ReadFile(filepath.Join(input, "tl-headers.json"))
	if err != nil {
		return err
	}
	var headers http.Header
	if err = json.Unmarshal(raw, &headers); err != nil {
		return err
	}
	body, err := os.ReadFile(filepath.Join(input, "tl.body"))
	if err != nil {
		return err
	}
	var tl map[string]any
	probeObserved, probePassed, probeStatus := false, false, 0
	for _, step := range saved.Steps {
		if step.Name == "tl" {
			if tl != nil {
				return fmt.Errorf("saved report contains multiple TL responses")
			}
			tl = map[string]any{"name": "tl", "status": step.Status, "x_kpsdk_r": headers.Get("x-kpsdk-r"), "x_kpsdk_r_present": kasadaHeaderPresent(headers, "x-kpsdk-r"), "error": step.Error, "response_read_error": step.ReadError}
			kasadaRecordTLState(tl, headers)
		}
		if step.Name == "fp-recheck-signed" || step.Name == "fp-recheck-browser-shape" || step.Name == "fp-recheck-iframe" {
			probeObserved, probeStatus = true, step.Status
			probe := map[string]any{"name": step.Name, "status": step.Status, "response_len": step.ResponseLen, "error": step.Error, "response_read_error": step.ReadError}
			if step.Challenge != nil {
				probe["looks_like_challenge"] = *step.Challenge
			}
			if step.Completion != nil {
				probe["completion_document_observed"] = *step.Completion
			}
			probePassed = kasadaFPProbePassed(probe)
		}
	}
	if tl == nil {
		return fmt.Errorf("saved report contains no TL response")
	}
	var decoded map[string]any
	reloadObserved, reload := false, false
	if json.Unmarshal(body, &decoded) == nil {
		reload, reloadObserved = decoded["reload"].(bool)
	}
	report := map[string]any{
		"input_dir": input, "network_requests": 0,
		"tl_status": tl["status"], "tl_response_body_bytes": len(body),
		"ct_nonempty": headers.Get("x-kpsdk-ct") != "", "ct_length": len(headers.Get("x-kpsdk-ct")),
		"tl_state_headers_valid":                          tl["tl_state_headers_valid"],
		"tl_state_issued":                                 kasadaTLStateIssued(tl),
		"tl_reinterrogation_absent":                       kasadaTLReinterrogationAbsent(tl),
		"tl_response_matches_reference":                   kasadaTLResponseMatchesReference(tl),
		"historical_report_tl_response_matches_reference": saved.TLMatches,
		"reload_observed":                                 reloadObserved, "reload_confirmed": reloadObserved && reload,
		"session_probe_observed": probeObserved, "session_probe_status": probeStatus, "session_probe_passed": probePassed,
		"limitation": "State issuance and the local reference shape do not establish acceptance of a later protected operation. Historical files remain unchanged.",
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "tl-header-audit.json"), report); err != nil {
		return err
	}
	fmt.Printf("Saved TL audit: state issued=%t, matches reference=%t, reload observed=%t, later FP passed=%t (status %d); no network\n", kasadaTLStateIssued(tl), kasadaTLResponseMatchesReference(tl), reloadObserved, probePassed, probeStatus)
	return nil
}
