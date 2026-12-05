// solve-api: a network-free Kasada solve service.
//
// The caller does every request to the protected site from its OWN address
// (GET /fp, GET ips.js, GET cloudflare trace, POST /tl). This service only
// turns what the caller fetched into the /tl body and its headers. It never
// contacts the site, so it has no IP to be rate limited.
//
//	GET  /devices   the device profiles and the headers each one must send
//	POST /solve     ips.js + /fp document in, /tl payload + headers out
//	GET  /health
//	GET  /ct        the one leg that DOES use the network: a full API-flow
//	                solve from this host, answers a passing ct (ct.go)
//	GET  /token     share endpoint: only {"ct":...,"reload":true} (ct.go)
//
// It runs the VM by starting the solver binary's `kasada-vm-child` mode once
// per request. Environment:
//
//	API_ADDR    listen address (default 127.0.0.1:8088)
//	API_KEY     if set, every request must send it as x-api-key
//	KASADA_BIN  solver binary (default ../kasada next to this folder)
//	API_SLOTS   VM runs at once (default: CPU count)
//	API_QUEUE   POST /solve calls that may wait for a slot (default: 150 - slots,
//	            so 150 calls are taken at once; past that the answer is 503)
//	API_KEEP=1  keep each request's work directory (debugging)
package main

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type device struct {
	Index          int               `json:"index"`
	Tag            string            `json:"tag"`
	Name           string            `json:"name"`
	UserAgent      string            `json:"userAgent"`
	AcceptLanguage string            `json:"acceptLanguage"`
	ClientHints    map[string]string `json:"clientHints"`
	Mobile         bool              `json:"mobile"`
	// InMix: the random draw (no device, or "mix") may pick this one. The
	// pool decides (kasada -mode pool-devices); a device out of the mix still
	// answers when named.
	InMix bool `json:"inMix"`
}

type solveRequest struct {
	// Device is the tag from GET /devices. The caller must have used that
	// device's user agent and client hints on /fp and ips.js already.
	Device string `json:"device"`
	// PageURL is the page that embeds Kasada (https://www.twitch.tv/).
	PageURL string `json:"pageUrl"`
	// FPURL and FPBody: the /fp request URL and its response body, as text.
	FPURL  string `json:"fpUrl"`
	FPBody string `json:"fpBody"`
	// IPSURL and IPSBody: the ips.js request URL and its response body. Both
	// empty when the challenge is inline in the /fp document (sso).
	IPSURL  string `json:"ipsUrl"`
	IPSBody string `json:"ipsBody"`
	// TraceBody is the text of https://cloudflare.com/cdn-cgi/trace fetched
	// through the SAME exit as the other requests: the program fetches it,
	// and the time zone of the session follows its `loc`.
	TraceBody string `json:"traceBody"`
	// FetchedAt is when /fp was received (RFC 3339). Default: now.
	FetchedAt string `json:"fetchedAt"`
	// The ips.js download as the caller saw it: bytes on the wire and
	// milliseconds. The program reports their ratio. Optional.
	IPSTransferSize float64 `json:"ipsTransferSize"`
	IPSDurationMS   float64 `json:"ipsDurationMs"`
	// TZ is the IANA zone of the caller's exit (America/New_York). Optional:
	// without it the zone follows the trace's country.
	TZ string `json:"tz"`
}

// cdRequest asks for the four request headers of a passed session. The
// caller posted /tl itself; ct and st come from that response, h and fc from
// its own GET /mfc (h sentinel "01").
type cdRequest struct {
	CT      string `json:"ct"`
	ST      string `json:"st"`
	H       string `json:"h"`
	FC      string `json:"fc"`
	Version string `json:"version"`
	Host    string `json:"host"`
}

type solveResponse struct {
	// Payload is the /tl request body, base64. POST the decoded bytes.
	Payload string `json:"payload"`
	// Headers go on the POST /tl beside the device's own headers.
	Headers        map[string]string `json:"headers"`
	TLURL          string            `json:"tlUrl"`
	Device         string            `json:"device"`
	UserAgent      string            `json:"userAgent"`
	AcceptLanguage string            `json:"acceptLanguage"`
	ClientHints    map[string]string `json:"clientHints"`
	PayloadBytes   int               `json:"payloadBytes"`
	ElapsedMS      int64             `json:"elapsedMs"`
}

type server struct {
	bin     string
	key     string
	keep    bool
	devices []device
	slots   chan struct{}
	// pending counts requests inside /solve; above limit the API answers 503
	// at once instead of letting a queue (and every answer time) grow.
	pending atomic.Int64
	limit   int64
	// ct is the site-facing half (/ct, /token); nil with CT_OFF=1. /Solver/cd
	// uses it for the build, h and fc when the caller leaves them out.
	ct *ctServer
}

func main() {
	promptThreads()
	s := &server{bin: os.Getenv("KASADA_BIN"), key: os.Getenv("API_KEY"), keep: os.Getenv("API_KEEP") == "1"}
	if s.bin == "" {
		self, _ := os.Executable()
		s.bin = filepath.Join(filepath.Dir(self), "..", "kasada")
		if _, err := os.Stat(s.bin); err != nil {
			s.bin = "../kasada"
		}
	}
	s.bin, _ = filepath.Abs(s.bin)
	raw, err := exec.Command(s.bin, "-mode", "pool-devices").Output()
	if err != nil {
		log.Fatalf("cannot read the device pool from %s: %v", s.bin, err)
	}
	if err = json.Unmarshal(raw, &s.devices); err != nil || len(s.devices) == 0 {
		log.Fatalf("bad device pool from %s: %v", s.bin, err)
	}
	slots := runtime.NumCPU()
	if n, err := strconv.Atoi(os.Getenv("API_SLOTS")); err == nil && n > 0 {
		slots = n
	}
	s.slots = make(chan struct{}, slots)
	queue := defaultQueue(slots)
	if n, err := strconv.Atoi(os.Getenv("API_QUEUE")); err == nil && n >= 0 {
		queue = n
	}
	s.limit = int64(slots + queue)
	addr := os.Getenv("API_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	if !slimOnly {
		mux.HandleFunc("/solve", s.auth(s.solve))
		mux.HandleFunc("/cd", s.auth(s.cd))
	}
	// The catmouse shape (catmouse.go): caller fetches /fp + /tl itself and
	// the API only builds the body + cd. Kept in the one-file exe too (user
	// 2026-11-22: "exe should work with the same way i send ... then it
	// should provide 4 headers back"), alongside /devices for the UA.
	mux.HandleFunc("/devices", s.auth(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.devices) }))
	mux.HandleFunc("/Solver/solve", s.auth(s.cmSolve))
	mux.HandleFunc("/Solver/cd", s.auth(s.cmCD))
	if os.Getenv("CT_OFF") != "1" {
		ct, err := newCTServer(s)
		if err != nil {
			log.Fatalf("GET /ct: %v (CT_OFF=1 runs the API without it)", err)
		}
		s.ct = ct
		mux.HandleFunc("/ct", s.auth(ct.handle))
		mux.HandleFunc("/token", s.auth(ct.token))
	}
	log.Printf("solve-api on http://%s  devices %d  vm slots %d  queue %d  solver %s", addr, len(s.devices), slots, queue, s.bin)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.key != "" && r.Header.Get("x-api-key") != s.key {
			writeJSON(w, 401, map[string]string{"error": "missing or wrong x-api-key"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// defaultInFlight is how many calls the server takes at once by default, on
// every route: POST /solve through VM slots + queue, /ct and /token through
// the client pool (CT_POOL). VMs at once stay one per core (API_SLOTS): more
// than that only made each one slower (remaining.md §11.100b).
const defaultInFlight = 150

// defaultQueue is the wait room that brings slots + queue to defaultInFlight.
func defaultQueue(slots int) int {
	if slots >= defaultInFlight {
		return 0
	}
	return defaultInFlight - slots
}

func (s *server) solve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	if s.pending.Add(1) > s.limit {
		s.pending.Add(-1)
		w.Header().Set("Retry-After", "1")
		writeJSON(w, 503, map[string]string{"error": "busy: every VM slot and queue place is taken, retry"})
		return
	}
	defer s.pending.Add(-1)
	var body io.Reader = io.LimitReader(r.Body, 8<<20)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "body is not gzip: " + err.Error()})
			return
		}
		body = io.LimitReader(zr, 8<<20)
	}
	var req solveRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "body is not JSON: " + err.Error()})
		return
	}
	began := time.Now()
	out, status, err := s.run(r.Context(), req)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	out.ElapsedMS = time.Since(began).Milliseconds()
	writeJSON(w, 200, out)
}

// flatSites lists the hosts whose /fp page is a fixed template of ct, im and
// version, all of which ride in the ips.js URL. For those the caller can send
// only ipsUrl + ipsBody + tz (the catmouse shape) and the page is rebuilt
// here byte for byte. tail is the constant part of the page's KPSDK:MC
// message (same in every saved twitch page 2026-11-14 .. 2026-11-21).
var flatSites = map[string]struct{ tail, page, mobilePage string }{
	"k.twitchcdn.net": {"D1gEBXBUXVxYQg:F142AkFRRE1F:ClkRBEFKW15XQgxZXA:BlkGE0pIQHhYUjZTXAY",
		"https://www.twitch.tv/", "https://m.twitch.tv/"},
}

// knownPages is the page that embeds Kasada, per /fp host, for callers that
// leave pageUrl out. Any site not listed here still works the fp way: send
// pageUrl (the page the browser is on). It is only a convenience default.
var knownPages = map[string]string{
	"sso.secureserver.net": "https://sso.secureserver.net/login?app=email&realm=pass",
	"k.twitchcdn.net":      "https://www.twitch.tv/",
}

// defaultPageURL is the parent page for a /fp fetch when the caller did not
// send one: the mapped page for a known fp host, else the fp origin itself
// (the common same-origin embed, where the Kasada host IS the site). A caller
// on a cross-origin site must send pageUrl so the body's referer is right.
func defaultPageURL(fpURL string) string {
	u, err := url.Parse(fpURL)
	if err != nil || u.Host == "" {
		return ""
	}
	if p := knownPages[u.Host]; p != "" {
		return p
	}
	return u.Scheme + "://" + u.Host + "/"
}

// fillFlat rebuilds fpUrl, fpBody, pageUrl and a trace from the ips.js URL.
// The VM uses the trace only for the country, and tz replaces that, so tz is
// required when no trace is sent.
func (req *solveRequest) fillFlat(mobile bool) error {
	u, err := url.Parse(req.IPSURL)
	if err != nil || u.Host == "" || !strings.HasSuffix(u.Path, "/ips.js") {
		return errors.New("ipsUrl is not an ips.js URL")
	}
	site, ok := flatSites[u.Host]
	if !ok {
		return fmt.Errorf("no /fp template for %s: send fpUrl and fpBody too", u.Host)
	}
	q := u.Query()
	ct, version, im := q.Get("KP_UIDz"), q.Get("x-kpsdk-v"), q.Get("x-kpsdk-im")
	if ct == "" || version == "" || im == "" {
		return errors.New("ipsUrl must carry KP_UIDz, x-kpsdk-v and x-kpsdk-im")
	}
	if req.TraceBody == "" {
		if req.TZ == "" {
			return errors.New("tz is required when no traceBody is sent (IANA zone of your exit)")
		}
		req.TraceBody = "h=cloudflare.com\n"
	}
	base := strings.TrimSuffix(u.Path, "/ips.js")
	req.FPURL = u.Scheme + "://" + u.Host + base + "/fp?x-kpsdk-v=" + version
	req.FPBody = "<!DOCTYPE html><html><head></head><body><script>window.KPSDK={};KPSDK.now=typeof performance!=='undefined'&&performance.now?performance.now.bind(performance):Date.now.bind(Date);KPSDK.start=KPSDK.now();window.parent.postMessage('KPSDK:MC:" +
		im + ":" + site.tail + "', '*');</script><script src=\"" + base + "/ips.js?KP_UIDz=" + ct + "&amp;x-kpsdk-v=" + version + "&amp;x-kpsdk-im=" + im + "\"></script></body></html>"
	if req.PageURL == "" {
		req.PageURL = site.page
		if mobile {
			req.PageURL = site.mobilePage
		}
	}
	return nil
}

// cd answers POST /cd: x-kpsdk-ct, -cd, -v and -h for one protected request.
// cd is single use and short lived: ask right before the request that needs it.
func (s *server) cd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	var req cdRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "body is not JSON: " + err.Error()})
		return
	}
	switch {
	case req.CT == "" || req.ST == "":
		writeJSON(w, 400, map[string]string{"error": "ct and st (from the /tl response) are required"})
		return
	case req.H == "" || req.Version == "" || req.Host == "":
		writeJSON(w, 400, map[string]string{"error": "h (from /mfc), version and host are required"})
		return
	}
	four, err := ctFourHeaders(r.Context(), req.CT, req.ST, req.H, req.FC, req.Version, req.Host, time.Now())
	if err != nil {
		writeJSON(w, 422, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, four)
}

func (s *server) run(ctx context.Context, req solveRequest) (*solveResponse, int, error) {
	var dev *device
	for i := range s.devices {
		if s.devices[i].Tag == req.Device {
			dev = &s.devices[i]
		}
	}
	if dev == nil && req.Device == "" && len(s.devices) > 0 {
		dev = &s.devices[0] // flat calls may leave the device out: the first one
	}
	if dev != nil && req.FPBody == "" && req.IPSURL != "" && req.IPSBody != "" {
		if err := req.fillFlat(dev.Mobile); err != nil {
			return nil, 400, err
		}
	}
	// Inline-challenge sites (sso): the caller sends the /fp page; the page
	// URL and the trace can be left out (tz replaces the trace's country).
	if req.FPBody != "" && req.FPURL != "" {
		if req.PageURL == "" {
			req.PageURL = defaultPageURL(req.FPURL)
		}
		if req.TraceBody == "" && req.TZ != "" {
			req.TraceBody = "h=cloudflare.com\n"
		}
	}
	switch {
	case dev == nil:
		return nil, 400, fmt.Errorf("device %q is not one of GET /devices", req.Device)
	case req.FPBody == "" || req.FPURL == "":
		return nil, 400, errors.New("fpUrl and fpBody are required")
	case req.PageURL == "":
		return nil, 400, errors.New("pageUrl is required")
	case req.TraceBody == "":
		return nil, 400, errors.New("traceBody is required (cloudflare.com/cdn-cgi/trace through the same exit)")
	case (req.IPSBody == "") != (req.IPSURL == ""):
		return nil, 400, errors.New("send both ipsUrl and ipsBody, or neither for an inline challenge")
	}
	if req.TZ != "" && !strings.Contains(req.TZ, "/") && req.TZ != "UTC" {
		return nil, 400, fmt.Errorf("tz %q is not an IANA zone name (Area/City)", req.TZ)
	}
	fpURL, err := url.Parse(req.FPURL)
	if err != nil || fpURL.Host == "" {
		return nil, 400, errors.New("fpUrl is not a URL")
	}
	at := time.Now()
	if req.FetchedAt != "" {
		if at, err = time.Parse(time.RFC3339Nano, req.FetchedAt); err != nil {
			return nil, 400, errors.New("fetchedAt must be RFC 3339")
		}
	}
	dir, err := os.MkdirTemp("", "solve-api-")
	if err != nil {
		return nil, 500, err
	}
	if !s.keep {
		defer os.RemoveAll(dir)
	}
	source := filepath.Join(dir, "ips.js")
	document := filepath.Join(dir, "fp.body")
	trace := filepath.Join(dir, "trace.body")
	scriptURL := req.IPSURL
	if req.IPSBody == "" {
		// Inline challenge: the browser names the /fp document as the script.
		source, scriptURL = document, req.FPURL
	} else if err = os.WriteFile(source, []byte(req.IPSBody), 0600); err != nil {
		return nil, 500, err
	}
	if err = os.WriteFile(document, []byte(req.FPBody), 0600); err != nil {
		return nil, 500, err
	}
	if err = os.WriteFile(trace, []byte(req.TraceBody), 0600); err != nil {
		return nil, 500, err
	}
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	spec := map[string]any{
		"Source": source, "PageURL": req.FPURL, "ScriptURL": scriptURL, "DocumentPath": document,
		"TracePath": trace, "ParentURL": req.PageURL, "Version": fpURL.Query().Get("x-kpsdk-v"), "At": at,
		"FPFresh": true, "FPSeed": binary.LittleEndian.Uint64(seed[:]), "FPDevice": dev.Index,
		"IPSTransferSize": req.IPSTransferSize, "IPSDurationMS": req.IPSDurationMS,
	}
	specPath := filepath.Join(dir, "spec.json")
	raw, _ := json.Marshal(spec)
	if err = os.WriteFile(specPath, raw, 0600); err != nil {
		return nil, 500, err
	}
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done(): // the caller went away while queued: spend no CPU on it
		return nil, 499, ctx.Err()
	}
	cmd := exec.CommandContext(ctx, s.bin, "-mode", "kasada-vm-child", "-input", specPath, "-out", filepath.Join(dir, "out"))
	cmd.Env = append(os.Environ(), "LIVE_EPHEMERAL=1")
	if req.TZ != "" {
		cmd.Env = append(cmd.Env, "LIVE_TZ="+req.TZ)
	}
	logOut, runErr := cmd.CombinedOutput()
	<-s.slots
	body, readErr := os.ReadFile(filepath.Join(dir, "out", "vm-payload.bin"))
	if runErr != nil || readErr != nil || len(body) < 10 {
		tail := strings.TrimSpace(string(logOut))
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		return nil, 422, vmFailure(tail, req.IPSBody)
	}
	var payload struct {
		Headers map[string]string `json:"headers"`
	}
	if raw, err = os.ReadFile(filepath.Join(dir, "out", "vm-payload.json")); err == nil {
		_ = json.Unmarshal(raw, &payload)
	}
	tl := *fpURL
	tl.Path, tl.RawQuery = strings.TrimSuffix(tl.Path, "/fp")+"/tl", ""
	return &solveResponse{Payload: base64.StdEncoding.EncodeToString(body), Headers: payload.Headers, TLURL: tl.String(),
		Device: dev.Tag, UserAgent: dev.UserAgent, AcceptLanguage: dev.AcceptLanguage, ClientHints: dev.ClientHints,
		PayloadBytes: len(body)}, 200, nil
}

// ipsLooksCut reports an ips.js body that stops before the script's closing
// call. Every full delivery is one function call ending "})();"; a download
// cut short by a proxy is not.
func ipsLooksCut(body string) bool {
	body = strings.TrimSpace(body)
	return body != "" && !strings.HasSuffix(body, "})();")
}

// vmFailure is the 422 for a solve that gave no /tl body. A cut ips.js gets
// its own name, because the fix is the caller's: fetch the script again.
func vmFailure(tail, ipsBody string) error {
	if ipsLooksCut(ipsBody) {
		return fmt.Errorf("ips_incomplete: ipsBody is cut short (%d bytes, no closing \"})();\"): the ips.js download did not finish; fetch /fp and ips.js again and retry (VM: %s)", len(ipsBody), tail)
	}
	return fmt.Errorf("the VM produced no /tl body: %s", tail)
}
