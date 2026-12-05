package main

import (
	"net/http"
	"testing"
)

// These exercise reporting logic. Browser reference observations remain the
// separately saved real-Chrome captures; no synthetic fingerprint is used here.
func TestKasadaFPProbePassed(t *testing.T) {
	base := map[string]any{"name": "fp-recheck-signed", "status": http.StatusOK,
		"response_len": 404, "looks_like_challenge": false,
		"completion_document_observed": true, "x_kpsdk_r": "1-Bw-reference"}
	cases := []struct {
		name   string
		key    string
		value  any
		remove bool
		want   bool
	}{
		{name: "signed positive observation", want: true},
		{name: "measured browser request shape", key: "name", value: "fp-recheck-browser-shape", want: true},
		{name: "header absence alone does not change probe", key: "x_kpsdk_r", value: "", want: true},
		{name: "unsigned", key: "name", value: "fp-recheck"},
		{name: "challenge status", key: "status", value: http.StatusTooManyRequests},
		{name: "challenge body", key: "looks_like_challenge", value: true},
		{name: "unclassified body", key: "looks_like_challenge", remove: true},
		{name: "unrecognized completion body", key: "completion_document_observed", value: false},
		{name: "unclassified completion body", key: "completion_document_observed", remove: true},
		{name: "empty body", key: "response_len", value: 0},
		{name: "missing body size", key: "response_len", remove: true},
		{name: "request failed", key: "error", value: "request failed"},
		{name: "body read failed", key: "response_read_error", value: "unexpected EOF"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			step := map[string]any{}
			for key, value := range base {
				step[key] = value
			}
			if c.key != "" {
				if c.remove {
					delete(step, c.key)
				} else {
					step[c.key] = c.value
				}
			}
			if got := kasadaFPProbePassed(step); got != c.want {
				t.Fatalf("got %t, want %t", got, c.want)
			}
		})
	}
}

func TestKasadaHeaderPresenceIncludesEmptyValues(t *testing.T) {
	for _, header := range []http.Header{
		{"X-Kpsdk-R": {""}}, {"x-kpsdk-r": nil}, {"X-KPSDK-R": {}},
	} {
		if !kasadaHeaderPresent(header, "x-kpsdk-r") {
			t.Fatal("present empty header was treated as absent")
		}
	}
	if kasadaHeaderPresent(http.Header{}, "x-kpsdk-r") {
		t.Fatal("absent header was treated as present")
	}
}

func TestKasadaTLCleanResponseRequiresObservedHeaderAbsence(t *testing.T) {
	for _, c := range []struct {
		name  string
		edits map[string]any
		want  bool
	}{
		{name: "clean response", want: true},
		{name: "unobserved header", edits: map[string]any{"x_kpsdk_r_present": nil}},
		{name: "present empty header", edits: map[string]any{"x_kpsdk_r_present": true}},
		{name: "inconsistent value", edits: map[string]any{"x_kpsdk_r": "synthetic-rejection"}},
		{name: "error status", edits: map[string]any{"status": http.StatusServiceUnavailable}},
		{name: "request error", edits: map[string]any{"error": "synthetic network error"}},
		{name: "body read error", edits: map[string]any{"response_read_error": "unexpected EOF"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			step := map[string]any{"name": "tl", "status": http.StatusOK, "x_kpsdk_r": "", "x_kpsdk_r_present": false}
			for key, value := range c.edits {
				step[key] = value
			}
			if got := kasadaTLReinterrogationAbsent(step); got != c.want {
				t.Fatalf("got %t, want %t", got, c.want)
			}
		})
	}
}

func TestKasadaTLHeaderStateClassification(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		ct, st    string
		reload    any
		readError bool
		want      bool
	}{
		{name: "empty body with issued headers", status: 200, ct: "synthetic-token", st: "1792686737328", want: true},
		{name: "reload false with issued headers", status: 200, ct: "synthetic-token", st: "1792686737328", reload: false, want: true},
		{name: "reload cannot replace ct", status: 200, st: "1792686737328", reload: true},
		{name: "reload cannot replace st", status: 200, ct: "synthetic-token", reload: true},
		{name: "invalid st", status: 200, ct: "synthetic-token", st: "NaN"},
		{name: "error status even with headers", status: 429, ct: "synthetic-token", st: "1792686737328"},
		{name: "unreadable response", status: 200, ct: "synthetic-token", st: "1792686737328", readError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			step := map[string]any{"name": "tl", "status": test.status, "x_kpsdk_r": "", "x_kpsdk_r_present": false}
			if test.reload != nil {
				step["reload"] = test.reload
			}
			if test.readError {
				step["response_read_error"] = "unexpected EOF"
			}
			header := http.Header{}
			header.Set("x-kpsdk-ct", test.ct)
			header.Set("x-kpsdk-st", test.st)
			kasadaRecordTLState(step, header)
			if got := kasadaTLStateIssued(step); got != test.want {
				t.Fatalf("state issued=%t, want %t", got, test.want)
			}
			if got := kasadaTLResponseMatchesReference(step); got != test.want {
				t.Fatalf("reference matches=%t, want %t", got, test.want)
			}
		})
	}
	step := map[string]any{"name": "tl", "status": 200, "reload": true, "response_headers_present": []string{"x-kpsdk-ct", "x-kpsdk-st"}, "x_kpsdk_r": "", "x_kpsdk_r_present": false}
	if kasadaTLResponseMatchesReference(step) {
		t.Fatal("presence-only legacy metadata was treated as value validation")
	}
}
