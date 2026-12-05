package main

// TLS and HTTP/2 fingerprint comparison.
//
// The header work proved the APPLICATION layer can be made to match Chrome.
// This measures the layer underneath it, which we have never configured at
// all: `crypto/tls` appears nowhere in this tree, so every HTTP leg sends
// Go's DEFAULT ClientHello. That gives a JA3/JA4 and an HTTP/2 settings
// fingerprint that identify the client as Go, not as Chrome, regardless of how
// correct the User-Agent and client hints are.
//
// CLAUDE.md records the transport as measured-not-the-gate twice (Chrome with
// a junk /tl body is re-interrogated exactly as Go is), and that evidence
// stands. But "not the gate for a junk body" is not "indistinguishable", and
// the two claims had been running together. This mode measures the difference
// instead of arguing about it.
//
// It asks a third-party TLS fingerprinting service what it sees, using the
// SAME client construction and the SAME headers as the live chain, so the
// answer describes our real transport and not a special case. Run the same
// endpoint in real Chrome with -mode live-chrome-measure to get the other side
// of the comparison.
import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// liveTLSProbeURL reports the caller's TLS and HTTP/2 fingerprint.
const liveTLSProbeURL = "https://tls.peet.ws/api/all"

// liveTLSProbeResult is one observation of our own client by the probe.
type liveTLSProbeResult struct {
	raw     []byte
	summary map[string]any
	ja4     string
	exts    []string
}

// liveTLSProbeOnce fetches the probe once and reduces the answer to the fields
// that identify the client.
func liveTLSProbeOnce(client *http.Client) (*liveTLSProbeResult, error) {
	request, err := http.NewRequest(http.MethodGet, liveTLSProbeURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "*/*")
	// Chrome's full header surface, including the Accept-Encoding list that
	// was leaking Go's bare "gzip".
	liveApplyChromeRequestHeaders(request, "", "", "")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("TLS probe unreachable: %w", err)
	}
	defer response.Body.Close()
	// Decoded here: setting Accept-Encoding by hand turns off net/http's
	// transparent gzip.
	body, err := liveDecodeResponseBody(response, 4<<20)
	if err != nil {
		return nil, err
	}
	var probe struct {
		TLS struct {
			JA3           string   `json:"ja3"`
			JA3Hash       string   `json:"ja3_hash"`
			JA4           string   `json:"ja4"`
			PeetPrint     string   `json:"peetprint"`
			PeetPrintHash string   `json:"peetprint_hash"`
			ClientRandom  string   `json:"client_random"`
			SessionID     string   `json:"session_id"`
			TLSVersionNeg string   `json:"tls_version_negotiated"`
			TLSVersionRec string   `json:"tls_version_record"`
			Ciphers       []string `json:"ciphers"`
			Extensions    []struct {
				Name string `json:"name"`
			} `json:"extensions"`
		} `json:"tls"`
		HTTP2 struct {
			AkamaiFingerprint     string `json:"akamai_fingerprint"`
			AkamaiFingerprintHash string `json:"akamai_fingerprint_hash"`
			SentFrames            []struct {
				FrameType string   `json:"frame_type"`
				Settings  []string `json:"settings"`
				Headers   []string `json:"headers"`
			} `json:"sent_frames"`
		} `json:"http2"`
		HTTPVersion string `json:"http_version"`
		Method      string `json:"method"`
		UserAgent   string `json:"user_agent"`
	}
	if err = json.Unmarshal(body, &probe); err != nil {
		return nil, fmt.Errorf("probe response is not the expected JSON (%d bytes): %w", len(body), err)
	}
	extensions := []string{}
	for _, e := range probe.TLS.Extensions {
		extensions = append(extensions, e.Name)
	}
	// Pseudo-header ORDER is itself a fingerprint: Chrome sends :method
	// :authority :scheme :path, Go sends :method :path :authority :scheme.
	pseudoOrder := []string{}
	for _, frame := range probe.HTTP2.SentFrames {
		if frame.FrameType != "HEADERS" {
			continue
		}
		for _, header := range frame.Headers {
			if strings.HasPrefix(header, ":") {
				name := header
				if cut := strings.Index(header, ":"); cut == 0 {
					if end := strings.Index(header[1:], ":"); end >= 0 {
						name = header[:end+1]
					}
				}
				pseudoOrder = append(pseudoOrder, name)
			}
		}
	}
	return &liveTLSProbeResult{raw: body, ja4: probe.TLS.JA4, exts: extensions,
		summary: map[string]any{
			"probe": liveTLSProbeURL, "http_version": probe.HTTPVersion,
			"tls_version_negotiated": probe.TLS.TLSVersionNeg,
			"ja3":                    probe.TLS.JA3, "ja3_hash": probe.TLS.JA3Hash, "ja4": probe.TLS.JA4,
			"peetprint": probe.TLS.PeetPrint, "peetprint_hash": probe.TLS.PeetPrintHash,
			"ciphers": probe.TLS.Ciphers, "extensions": extensions,
			"akamai_fingerprint":      probe.HTTP2.AkamaiFingerprint,
			"akamai_fingerprint_hash": probe.HTTP2.AkamaiFingerprintHash,
			"h2_pseudo_header_order":  pseudoOrder,
			"user_agent_echoed":       probe.UserAgent,
			"limitation": "A third-party probe reports what IT observes. It establishes that our " +
				"transport differs from Chrome's; it does not establish that Kasada checks the " +
				"same things.",
		}}, nil
}

// liveTLSFingerprint measures the hello TWICE in one process.
//
// Measured reason, not caution: with pre_shared_key in the spec and
// OmitEmptyPsk set, a FIRST contact has no session ticket and correctly omits
// extension 41 — the run on 2026-10-20 returned
// `t13d1517h2_8daaf6152771_dcad5a053991`, 17 extensions, against Chrome's 18.
// Chrome's measured hello carries 41 because Chrome had a ticket and resumed.
// A one-request probe can therefore never show parity, however correct the
// client is, and reading that 17 as a defect would be a measurement artefact.
//
// So pass 2 forces a brand-new handshake on the same transport: the idle
// connection is closed first, because a reused keep-alive connection performs
// no handshake at all and would re-report pass 1's fingerprint.
func liveTLSFingerprint(out string) error {
	if out == "" {
		return fmt.Errorf("-out must be a directory")
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	// Constructed exactly as the chain's clients are, and with ONE transport
	// across both passes so the session cache is shared — which is the whole
	// mechanism under test.
	// The chain's client stack: tls-client (livetlsclient.go), the same profile
	// and header order the live solve sends. ONE client across both passes so
	// the session cache is shared, which is the mechanism under test.
	jar, _ := cookiejar.New(nil)
	transport, err := newLiveBrowserClient(30 * time.Second)
	if err != nil {
		return err
	}
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fmt.Printf("client stack: bogdanfinn/tls-client, profile %s\n", transport.Profile())

	names := []string{"first-contact", "resumed"}
	files := []string{"go-tls-summary.json", "go-tls-resumed.json"}
	results := make([]*liveTLSProbeResult, len(names))
	for pass := range names {
		if pass > 0 {
			// Drop the pooled connection so the next request handshakes again,
			// and leave a gap: two back-to-back requests earned a
			// "connection reset by peer" from this probe on 2026-10-20.
			transport.CloseIdleConnections()
			time.Sleep(2 * time.Second)
		}
		result, err := liveTLSProbeOnce(client)
		if err != nil {
			// A failed pass 2 is reported, not fatal: pass 1 is still a result,
			// and this probe resets connections under rapid reuse.
			fmt.Printf("  %-14s FAILED: %v\n", names[pass], err)
			continue
		}
		results[pass] = result
		result.summary["pass"] = names[pass]
		if err = os.WriteFile(filepath.Join(out, "go-tls-"+names[pass]+".raw.json"), result.raw, 0600); err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(out, files[pass]), result.summary); err != nil {
			return err
		}
		fmt.Printf("Go client as the server sees it (%s):\n", names[pass])
		fmt.Printf("  http_version      %v\n", result.summary["http_version"])
		fmt.Printf("  ja4               %s\n", result.ja4)
		fmt.Printf("  extension count   %d\n", len(result.exts))
		fmt.Printf("  akamai h2 fp      %v\n", result.summary["akamai_fingerprint"])
	}
	// The comparison that matters, stated by the mode rather than left to the
	// reader: Chrome 155's measured hello, and whether resumption added 41.
	report := map[string]any{
		"chrome_155_measured_ja4": liveChromeMeasuredJA4,
		"chrome_155_extensions":   liveChromeMeasuredExtensionCount,
		"expectation": "A first contact omits pre_shared_key and so reports one extension fewer " +
			"than Chrome; a resumed handshake carries it and should match Chrome's count.",
	}
	for pass := range names {
		if results[pass] == nil {
			report[names[pass]] = "failed"
			continue
		}
		report[names[pass]] = map[string]any{
			"ja4": results[pass].ja4, "extension_count": len(results[pass].exts),
			"has_pre_shared_key": liveTLSHasPreSharedKey(results[pass].exts),
			"matches_chrome_count": len(results[pass].exts)-liveTLSGREASECount(results[pass].exts) ==
				liveChromeMeasuredExtensionCount,
		}
	}
	return writeJSON(filepath.Join(out, "go-tls-passes.json"), report)
}

// liveChromeMeasuredJA4 and liveChromeMeasuredExtensionCount are the real
// Chrome 155.0.8059.85 values from evidence/2026-10-20/tls/tlschrome.json, so
// the mode states the target instead of leaving it in a document.
const (
	liveChromeMeasuredJA4            = "t13d1518h2_8daaf6152771_e2d80978ab2e"
	liveChromeMeasuredExtensionCount = 18
)

// liveTLSHasPreSharedKey reports whether the probe saw extension 41.
func liveTLSHasPreSharedKey(extensions []string) bool {
	for _, name := range extensions {
		if strings.Contains(name, "pre_shared_key") {
			return true
		}
	}
	return false
}

// liveTLSGREASECount counts the GREASE entries, which JA4 discards and which
// must therefore be excluded before comparing a count with Chrome's 18.
func liveTLSGREASECount(extensions []string) int {
	count := 0
	for _, name := range extensions {
		if strings.Contains(name, "GREASE") {
			count++
		}
	}
	return count
}
