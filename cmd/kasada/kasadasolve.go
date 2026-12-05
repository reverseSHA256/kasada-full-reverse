package main

// Kasada header solver: config in, four headers out.
//
// Interface as specified by the user:
//
//	{"type":"kasada","url":"https://passport.twitch.tv","user_agent":"<ua>",
//	 "ua_version":145,
//	 "kasada_config":{"p_js_path":"/<uuid>/<uuid>/p.js",
//	                  "fp_host":"passport.twitch.tv","tl_host":"gql.twitch.tv"}}
//
//	-> {"x-kpsdk-ct":"...","x-kpsdk-cd":"{...}","x-kpsdk-v":"j-1.2.xxx","x-kpsdk-h":"..."}
//
// fp_host and tl_host are genuinely different hosts: the fingerprint page is
// served by the app shell and /tl by the protected API subdomain. The SAME
// User-Agent is used on every request, and the sec-ch-ua client hints are
// derived from ua_version so the hints cannot contradict it.
//
// Pure Go: no browser, no CDP, no JS engine, no sandbox. The cd proof-of-work
// is computed by vm.
//
// The acquisition order mirrors the SDK: page/p.js, /fp, the ips.js URL parsed
// from that response, the binary /tl body, then /mfc. /tl success requires the
// returned ct/st headers; an optional JSON reload field is recorded separately.
// ct/st and fc/h from /mfc become the state used by later requests.
import (
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

type kasadaSolveConfig struct {
	Type         string `json:"type"`
	URL          string `json:"url"`
	UserAgent    string `json:"user_agent"`
	UAVersion    int    `json:"ua_version"`
	KasadaConfig struct {
		PJSPath string `json:"p_js_path"`
		FPHost  string `json:"fp_host"`
		TLHost  string `json:"tl_host"`
	} `json:"kasada_config"`
	// Optional proof-of-work difficulty; the observed defaults are 10 and 2.
	QDW float64 `json:"qdw"`
	XQN int     `json:"xqn"`
	YKJ string  `json:"ykj"`
	// Optional verification: where to forward the solved headers, and a real
	// operation to run with the token they earn.
	ProtectedURL      string `json:"protected_url"`
	ProtectedQueryURL string `json:"protected_query_url"`
	ProtectedQuery    string `json:"protected_query"`
	ClientID          string `json:"client_id"`
	// CDConstant is the published name for the proof-of-work constant; ykj is
	// the name the ported seed uses. kasadaProofConstant resolves the two.
	CDConstant string `json:"cd_constant"`
	// Version pins the build to request from /fp. MEASURED: the host serves
	// whatever build the client asks for — `?x-kpsdk-v=j-1.2.917` serves 917,
	// and requesting /fp with no version at all serves j-1.2.522. p.js carries
	// no `j-1.2.x` literal (checked: 158,072 bytes, zero matches), so it cannot
	// be read out by string match; the real page derives it at run time. Left
	// empty, this solver requests /fp bare and reports whatever the document
	// says, which still produces a working header set.
	Version string `json:"version"`
	// HState is the two-character x-kpsdk-h value presented to /mfc. MEASURED:
	// /mfc ECHOES the prefix — send "01" and it returns "01F4…", send "02" and
	// it returns "02F4…" — and omitting the header entirely gets a 304 with no
	// h at all, so it must be sent. Defaults to "02" per the acceptance bar;
	// "01" is what p.js sends and what the live Chrome session carried.
	HState string `json:"h_state"`
	// Repeat runs the protected operation this many times, rotating ct and
	// recomputing cd between each, to show the result is a usable session.
	Repeat int `json:"repeat"`
	// Resume an acquisition made by this Go client while inspecting a newly
	// rotated decoder. Only the four GET responses are reused; the VM body,
	// /tl POST, recheck and proof of work are generated in this invocation.
	AcquisitionDir string `json:"acquisition_dir"`
	// CookieState resumes only cookies written by an earlier pure-Go solve.
	// It never reads a browser profile. The next state is saved privately as
	// session-cookies.json in the output directory.
	CookieState string `json:"cookie_state"`
	// RecheckMode is "signed" by default. "browser" reproduces the measured
	// native fetch shape, which carries the session cookies but no x-kpsdk-*
	// request headers on the post-/tl /fp fetch.
	RecheckMode string `json:"recheck_mode"`
}

type kasadaCookieState struct {
	URL     string         `json:"url"`
	Cookies []*http.Cookie `json:"cookies"`
}

var kasadaVersionPattern = regexp.MustCompile(`j-\d+\.\d+\.\d+`)

// kasadaClientHints builds sec-ch-ua headers whose brand version agrees with
// the configured ua_version, so the hints and the User-Agent cannot disagree.
//
// The brand LIST is the one real Chrome sends, captured by REA from the real
// `POST /tl`: `"Google Chrome";v="<n>", "Chromium";v="<n>", "Not(A:Brand";v="24"`.
//
// This used to send `"Not?A_Brand";v="24", "Chromium";v="<n>"`, which is wrong
// three ways and all three are detectable: it names **no "Google Chrome"
// brand** — that absence is the Chrome FOR TESTING signature, not Chrome's —
// it spells the placeholder brand `Not?A_Brand` where Chrome 155 writes
// `Not(A:Brand`, and the greased brand's own version is fixed at 24 while the
// real browser brands carry the Chrome version.
//
// The version stays driven by ua_version rather than hardcoded, because a
// caller supplying its own User-Agent must get hints that agree with THAT
// value; liveChromeClientHints() is the constant form for the fixture.
func kasadaClientHints(uaVersion int) map[string]string {
	// The greased brand, its version and the ORDER change with the Chrome
	// version. Two are measured on this Mac: 156 and 157 (its own NetLog,
	// config/devices/mac-chrome/kasada-legs.txt). A later version keeps 157's shape
	// until it is measured; that is a guess, not a measurement.
	// Since 2026-11-22 built from Chromium's own shuffle rule (greasebrands.go),
	// which reproduces measured 155, 156 and 157.
	brands := secCHUA(uaVersion, "Google Chrome")
	return map[string]string{
		"sec-ch-ua":          brands,
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"macOS"`,
	}
}

// kasadaSolvePrintf is the solver's per-run narration. A service driving many
// solves at once wants its own one-line-per-solve view instead (kasada-serve
// prints it), so SERVE_QUIET=1 silences this without touching solve.json.
var kasadaSolveQuiet = os.Getenv("SERVE_QUIET") == "1"

func kasadaHeaderPresent(header http.Header, name string) bool {
	for key := range header {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// kasadaTLState reads the session state /tl issues. It is carried in headers,
// so it is observed independently of the response body: a /tl can issue a
// usable ct/st and still answer with zero bytes, which is what every real
// Chrome capture in this project does.
func kasadaTLState(header http.Header) (ct string, st float64, ok bool) {
	ct = header.Get("x-kpsdk-ct")
	st, err := strconv.ParseFloat(header.Get("x-kpsdk-st"), 64)
	return ct, st, ct != "" && err == nil && !math.IsNaN(st) && !math.IsInf(st, 0)
}

// An empty header value still means the header was returned. Require explicit
// presence evidence so older reports and unobserved requests cannot pass.
func kasadaTLReinterrogationAbsent(step map[string]any) bool {
	present, measured := step["x_kpsdk_r_present"].(bool)
	if step["name"] != "tl" || step["status"] != http.StatusOK || !measured || present || step["x_kpsdk_r"] != "" {
		return false
	}
	for _, key := range []string{"error", "response_read_error"} {
		if value, exists := step[key]; exists && value != nil && value != "" {
			return false
		}
	}
	return true
}

// Record validation without putting token or timestamp values into summaries.
func kasadaRecordTLState(step map[string]any, header http.Header) {
	_, _, valid := kasadaTLState(header)
	step["tl_state_headers_valid"] = valid
}

func kasadaTLStateIssued(step map[string]any) bool {
	if step["name"] != "tl" || step["status"] != http.StatusOK || step["tl_state_headers_valid"] != true {
		return false
	}
	for _, key := range []string{"error", "response_read_error"} {
		if value, exists := step[key]; exists && value != nil && value != "" {
			return false
		}
	}
	return true
}

// The captured reference has HTTP 200, valid ct/st and no re-interrogation
// header. Its response body may be empty. This is not a protected-operation
// acceptance verdict, and presence-only historical reports are insufficient.
func kasadaTLResponseMatchesReference(step map[string]any) bool {
	return kasadaTLStateIssued(step) && kasadaTLReinterrogationAbsent(step)
}

var kasadaFPCompletionMessage = regexp.MustCompile(`KPSDK\.message\s*=\s*['"](KPSDK:DONE:[^'"\r\n]+)['"]`)

// kasadaFPProbePassed implements the saved real-Chrome reference observation:
// the page fetch returned 200 with a nonempty non-challenge completion document.
// Missing classification, missing body, failed reads and an unsigned probe do
// not establish that observation. Header presence or absence is not the gate.
// This probe does not demonstrate a protected operation or literal reload:true.
func kasadaFPProbePassed(step map[string]any) bool {
	if (step["name"] != "fp-recheck-signed" && step["name"] != "fp-recheck-browser-shape" && step["name"] != "fp-recheck-iframe") || step["status"] != http.StatusOK {
		return false
	}
	challenge, classified := step["looks_like_challenge"].(bool)
	length, measured := step["response_len"].(int)
	if !classified || challenge || !measured || length <= 0 {
		return false
	}
	if completed, observed := step["completion_document_observed"].(bool); !observed || !completed {
		return false
	}
	for _, key := range []string{"error", "response_read_error"} {
		if value, exists := step[key]; exists && value != nil && value != "" {
			return false
		}
	}
	return true
}
