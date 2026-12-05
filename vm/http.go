package vm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const MaxRequestBytes = 4 << 20

func (p *Pipeline) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int, message string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
		}
		if r.URL.Path != "/analyze" {
			fail(http.StatusNotFound, "use POST /analyze")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(http.StatusMethodNotAllowed, "use POST /analyze")
			return
		}
		defer r.Body.Close()
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
		decoder.DisallowUnknownFields()
		var req *Request
		if err := decoder.Decode(&req); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		if req == nil {
			fail(http.StatusBadRequest, "request must be a JSON object")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			fail(http.StatusBadRequest, "expected exactly one JSON request")
			return
		}
		report, err := p.Analyze(r.Context(), *req)
		if err != nil {
			fail(http.StatusUnprocessableEntity, err.Error())
			return
		}
		w.Header().Set("X-VM-Pipeline", strings.Join(report.Pipeline, ","))
		_ = json.NewEncoder(w).Encode(report)
	})
}
