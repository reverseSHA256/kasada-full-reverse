package vm

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestHTTPAllAnalysisRequestsUsePipeline(t *testing.T) {
	handler := NewPipeline(fixture(t)).Handler()
	cases := []struct {
		name, method, path, body string
		status                   int
	}{
		{"valid", http.MethodPost, "/analyze", `{"program":{"ints":[43,9,7,128,72]}}`, 200},
		{"bad_opcode", http.MethodPost, "/analyze", `{"program":{"ints":[999]}}`, 422},
		{"truncated", http.MethodPost, "/analyze", `{"program":{"ints":[52,4]}}`, 422},
		{"unknown_field", http.MethodPost, "/analyze", `{"skip_vm":true}`, 400},
		{"unknown_program_field", http.MethodPost, "/analyze", `{"program":{"ints":[72],"skip_vm":true}}`, 400},
		{"multiple_requests", http.MethodPost, "/analyze", `{} {}`, 400},
		{"null", http.MethodPost, "/analyze", `null`, 400},
		{"invalid_json", http.MethodPost, "/analyze", `{`, 400},
		{"too_large", http.MethodPost, "/analyze", `{"query":"` + strings.Repeat("x", MaxRequestBytes) + `"}`, 400},
		{"method", http.MethodGet, "/analyze", ``, 405},
		{"no_bypass_route", http.MethodPost, "/raw", `{}`, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != c.status {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if rec.Code != 200 {
				if rec.Header().Get("X-VM-Pipeline") != "" {
					t.Fatal("failed request marked analyzed")
				}
				return
			}
			var r Report
			if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if strings.Join(r.Pipeline, ",") != rec.Header().Get("X-VM-Pipeline") || len(r.Pipeline) != 8 || r.Instructions[0].Simplified != "R4 = 7" {
				t.Fatalf("pipeline bypassed: %+v", r)
			}
			if r.Pipeline[7] != "data_flow" || len(r.DataFlow.Functions) != 1 || len(r.DataFlow.Functions[0].Instructions) != 2 || !r.DataFlow.Functions[0].Instructions[0].Reachable {
				t.Fatalf("data flow omitted replacement program entry: %+v", r.DataFlow)
			}
		})
	}
	var wg sync.WaitGroup
	for j := 0; j < 8; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/analyze", strings.NewReader(`{"program":{"ints":[72]}}`)))
			if rec.Code != 200 {
				t.Errorf("concurrent request failed: %s", rec.Body.String())
			}
		}()
	}
	wg.Wait()
}
