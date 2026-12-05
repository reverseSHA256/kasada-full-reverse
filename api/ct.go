package main

// GET /ct: the one endpoint of solve-api that DOES contact the site (user
// 2026-11-16: "use api folder solves its faster and optimized"). Each call
// is the API flow end to end from this host: GET /fp (+ ips.js when the
// document names one) and the cloudflare trace in parallel, the VM through
// s.run (same code as POST /solve), then POST /tl. The answer is the ct /tl
// issues. No page load, no /mfc, no post-/tl recheck: that is what makes it
// faster than kasada-serve's full chain.
//
//	CT_CONFIG   site config (default ../config/sso.json, run from api/; the
//	            one-file exe has none: a call names its site, fpUrl + pageUrl)
//	CT_POOL     tls-client clients kept warm (default 150)
//	CT_RETRIES  extra tries when /tl does not pass (default 2)
//	CT_PAGE=1   load the page first (seeds the site's cookies)
//
//	GET /ct[?device=mac|phone|edge][&fpUrl=&pageUrl=][&proxy=] -> {"ct","st","r_code","device","user_agent","cookie","attempts","ms",...}

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/klauspost/compress/zstd"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const ctAcceptEncoding = "gzip, deflate, br, zstd"

const ctNavAccept = "text/html,application/xhtml+xml,application/xml;q=0.9," +
	"image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"

// Chrome 155 header order per leg, copied from cmd/kasada/livetlsclient.go
// (NetLog-measured on sso).
var (
	ctNavOrder = []string{"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests",
		"user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"sec-fetch-storage-access", "referer", "accept-encoding", "accept-language", "cookie"}
	ctSubOrder = []string{"sec-ch-ua-platform", "user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "origin",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-storage-access", "referer",
		"accept-encoding", "accept-language", "cookie"}
	ctTLOrder = []string{"content-length", "x-kpsdk-ct", "sec-ch-ua-platform", "x-kpsdk-dt", "sec-ch-ua",
		"x-kpsdk-im", "sec-ch-ua-mobile", "x-kpsdk-v", "user-agent", "content-type", "accept", "origin",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie"}
)

type ctSite struct {
	PageURL string
	FPHost  string
	PJSURL  string
	Base    string // https://<fp_host>/<a>/<b>
	HState  string // x-kpsdk-h sentinel sent to /mfc (config h_state, default "01")
}

func loadCTSite(file string) (ctSite, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return ctSite{}, err
	}
	var cfg struct {
		URL          string `json:"url"`
		HState       string `json:"h_state"`
		KasadaConfig struct {
			PJSPath string `json:"p_js_path"`
			FPHost  string `json:"fp_host"`
		} `json:"kasada_config"`
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return ctSite{}, err
	}
	if cfg.URL == "" || cfg.KasadaConfig.FPHost == "" || cfg.KasadaConfig.PJSPath == "" {
		return ctSite{}, errors.New("config needs url, kasada_config.fp_host and kasada_config.p_js_path")
	}
	base := "https://" + cfg.KasadaConfig.FPHost + path.Dir(cfg.KasadaConfig.PJSPath)
	if cfg.HState == "" {
		cfg.HState = "01"
	}
	return ctSite{PageURL: cfg.URL, FPHost: cfg.KasadaConfig.FPHost,
		PJSURL: "https://" + cfg.KasadaConfig.FPHost + cfg.KasadaConfig.PJSPath, Base: base, HState: cfg.HState}, nil
}

// ctSiteRelation is Sec-Fetch-Site of a request from the page to fp_host, and
// the Referer strict-origin-when-cross-origin leaves.
func ctSiteRelation(pageURL, fpHost string) (site, referer string) {
	u, err := url.Parse(pageURL)
	if err != nil {
		return "cross-site", pageURL
	}
	if u.Hostname() == fpHost {
		return "same-origin", pageURL
	}
	return "cross-site", u.Scheme + "://" + u.Host + "/"
}

// ctTLCode reads Kasada's verdict, the first byte of x-kpsdk-r (7 = pass).
func ctTLCode(r string) int {
	i := strings.Index(r, "-")
	if i < 0 {
		return -1
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding, base64.StdEncoding} {
		if raw, err := enc.DecodeString(r[i+1:]); err == nil && len(raw) > 0 {
			return int(raw[0])
		}
	}
	return -1
}

var ctIPSPattern = regexp.MustCompile(`src="([^"]*ips\.js[^"]*)"`)

type ctServer struct {
	s        *server
	site     ctSite // CT_CONFIG site; used when a call names none
	hasSite  bool   // false: no default site (the one-file exe), every call names its own
	pool     chan tlsclient.HttpClient
	retries  int
	page     bool
	shareKey string
	proxy    string  // CT_PROXY, normalised to a URL; "" = direct. Never logged with credentials.
	rate     *ctRate // CT_MAX_CPM governor; nil = no cap.

	mu       sync.Mutex
	versions map[string]ctVersion // build per site (Base)
	mfc      map[string]ctMFC     // h and fc per site + UA + build (not session-bound)
	turn     atomic.Uint64        // round robin over the mix (user 2026-11-18: rotate all 3)
}

// ctMFC is one /mfc answer. h and fc are host/UA-bound, not session-bound
// (three cookieless fetches byte-identical, remaining.md §11.90), so they are
// kept 5 minutes per user agent and build, as the main solver does.
type ctMFC struct {
	h, fc string
	at    time.Time
}

// mfcFor returns h and fc for this device and build, fetching /mfc on a miss.
// Same-origin pages (sso) send no preflight; a cross-site page does.
func (c *ctServer) mfcFor(ctx context.Context, cl tlsclient.HttpClient, ks ctSite, dev *device, version, site, referer string) (h, fc string, err error) {
	key := mfcKey(ks, dev.UserAgent, version)
	c.mu.Lock()
	if m, ok := c.mfc[key]; ok && time.Since(m.at) < 5*time.Minute {
		c.mu.Unlock()
		return m.h, m.fc, nil
	}
	c.mu.Unlock()
	target := ks.Base + "/mfc"
	origin := ""
	if u, perr := url.Parse(ks.PageURL); perr == nil {
		origin = u.Scheme + "://" + u.Host
	}
	if site != "same-origin" {
		_, _ = c.send(ctx, cl, dev, "OPTIONS", target, map[string]string{"Accept": "*/*",
			"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-kpsdk-h,x-kpsdk-v",
			"Origin": origin, "Referer": referer, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": site,
			"Sec-Fetch-Dest": "empty", "sec-ch-ua": "", "sec-ch-ua-mobile": "", "sec-ch-ua-platform": ""}, nil, nil)
	}
	headers := map[string]string{"Accept": "*/*", "x-kpsdk-v": version, "x-kpsdk-h": ks.HState,
		"Referer": referer, "Sec-Fetch-Site": site, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	if site != "same-origin" {
		headers["Origin"] = origin
	}
	var leg ctLeg
	for try := 0; try < 3; try++ {
		if leg, err = c.send(ctx, cl, dev, "GET", target, headers, nil, nil); err == nil {
			break
		}
	}
	if err != nil {
		return "", "", err
	}
	h, fc = leg.header.Get("x-kpsdk-h"), leg.header.Get("x-kpsdk-fc")
	if h == "" {
		return "", "", fmt.Errorf("/mfc %d gave no x-kpsdk-h", leg.status)
	}
	c.mu.Lock()
	if c.mfc == nil {
		c.mfc = map[string]ctMFC{}
	}
	c.mfc[key] = ctMFC{h: h, fc: fc, at: time.Now()}
	c.mu.Unlock()
	return h, fc, nil
}

// ctFourHeaders builds the headers a protected request carries, as the main
// solver does (cmd/kasada/kasadasolve.go freshInputs, vm.BuildHeaders, qdw 10,
// xqn 2, no ykj): ct and h echoed, v the build, cd a fresh proof keyed to this
// ct and the /tl st. A cd is single-use: one protected request, sent at once.
func ctFourHeaders(ctx context.Context, ct, st, h, fc, version, domain string, now time.Time) (map[string]string, error) {
	if ct == "" {
		return nil, errors.New("no x-kpsdk-ct to build headers from")
	}
	stMS, err := strconv.ParseFloat(st, 64)
	if err != nil {
		return nil, fmt.Errorf("x-kpsdk-st %q: %w", st, err)
	}
	id := make([]byte, 16)
	if _, err = crand.Read(id); err != nil {
		return nil, err
	}
	began := time.Now()
	ms := float64(now.UnixMilli())
	in := vm.CDInputs{CT: ct, FeatureConfig: fc, Domain: domain, Config: vm.WorkSpec{QDW: 10, XQN: 2},
		ST: stMS, RST: ms, Now: ms, ID: hex.EncodeToString(id), CryptoEnabled: true,
		Method: http.MethodPost, Version: version}
	in.PerfEnd = float64(time.Since(began).Microseconds()) / 1000
	return vm.BuildHeaders(ctx, in, h)
}

func newCTServer(s *server) (*ctServer, error) {
	file := os.Getenv("CT_CONFIG")
	if file == "" {
		file = defaultSiteConfig
	}
	var site ctSite
	var err error
	if file != "" {
		if site, err = loadCTSite(file); err != nil {
			return nil, fmt.Errorf("CT_CONFIG %s: %w", file, err)
		}
	}
	size := defaultInFlight
	if n, err := strconv.Atoi(os.Getenv("CT_POOL")); err == nil && n > 0 {
		size = n
	}
	c := &ctServer{s: s, site: site, hasSite: file != "", pool: make(chan tlsclient.HttpClient, size), retries: 2,
		page: os.Getenv("CT_PAGE") == "1", shareKey: os.Getenv("TOKEN_KEY")}
	if n, err := strconv.Atoi(os.Getenv("CT_RETRIES")); err == nil && n >= 0 {
		c.retries = n
	}
	if raw := strings.TrimSpace(os.Getenv("CT_PROXY")); raw != "" {
		if c.proxy, err = ctProxyURL(raw); err != nil {
			return nil, fmt.Errorf("CT_PROXY: %w", err)
		}
	}
	if n, err := strconv.Atoi(os.Getenv("CT_MAX_CPM")); err == nil && n > 0 {
		c.rate = newCTRate(n)
	}
	// chrome_152, non-PSK: the project's default profile (cmd/kasada/livetlsclient.go).
	profile, ok := profiles.MappedTLSClients["chrome_152"]
	if !ok {
		return nil, errors.New("tls-client has no chrome_152 profile")
	}
	for i := 0; i < size; i++ {
		client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
			tlsclient.WithTimeoutSeconds(25), tlsclient.WithClientProfile(profile),
			tlsclient.WithCookieJar(tlsclient.NewCookieJar()), tlsclient.WithNotFollowRedirects())
		if err != nil {
			return nil, err
		}
		c.pool <- client
	}
	if c.hasSite {
		log.Printf("/ct + /token: %d calls at once (default site %s; a call's fpUrl names another)", size, site.PageURL)
	} else {
		log.Printf("/ct + /token: %d calls at once, no default site: every call names its site (fpUrl, pageUrl)", size)
	}
	if c.proxy != "" {
		u, _ := url.Parse(c.proxy)
		log.Printf("/ct egress: PROXY %s (new session per solve)", u.Host)
	} else {
		if slimOnly {
			log.Printf("/ct egress: the caller's proxy, required on every call (?proxy=user:pass:host:port)")
		} else {
			log.Printf("/ct egress: DIRECT (this host's own address)")
		}
	}
	if c.rate != nil {
		log.Printf("/ct governor: <= %d solves/min (CT_MAX_CPM)", c.rate.cpm)
	}
	return c, nil
}

type ctLeg struct {
	status  int
	header  fhttp.Header
	body    []byte
	elapsed time.Duration
}

func ctDecode(encoding string, body []byte) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, nil
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r = zr
	case "deflate":
		r = flate.NewReader(bytes.NewReader(body))
	case "br":
		r = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, fmt.Errorf("unknown content-encoding %q", encoding)
	}
	return io.ReadAll(io.LimitReader(r, 16<<20))
}

func (c *ctServer) send(ctx context.Context, cl tlsclient.HttpClient, dev *device, method, target string,
	headers map[string]string, order []string, body []byte) (ctLeg, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := fhttp.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return ctLeg{}, err
	}
	req.Header.Set("User-Agent", dev.UserAgent)
	req.Header.Set("Accept-Language", dev.AcceptLanguage)
	req.Header.Set("Accept-Encoding", ctAcceptEncoding)
	for k, v := range dev.ClientHints {
		req.Header.Set(k, v)
	}
	for k, v := range headers {
		if v == "" {
			req.Header.Del(k)
			continue
		}
		req.Header.Set(k, v)
	}
	if order != nil {
		req.Header[fhttp.HeaderOrderKey] = order
	}
	began := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return ctLeg{}, fmt.Errorf("%s %s: %w", method, target, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return ctLeg{}, fmt.Errorf("%s %s read: %w", method, target, err)
	}
	if raw, err = ctDecode(resp.Header.Get("Content-Encoding"), raw); err != nil {
		return ctLeg{}, fmt.Errorf("%s %s decode: %w", method, target, err)
	}
	return ctLeg{status: resp.StatusCode, header: resp.Header, body: raw, elapsed: time.Since(began)}, nil
}

// buildVersion is the build p.js names (x-kpsdk-v), cached for 10 minutes.
func (c *ctServer) buildVersion(ctx context.Context, cl tlsclient.HttpClient, ks ctSite, dev *device, site, referer string) (string, error) {
	if v, ok := c.getVersion(ks); ok {
		return v, nil
	}
	leg, err := c.send(ctx, cl, dev, "GET", ks.PJSURL, map[string]string{"Accept": "*/*", "Referer": referer,
		"Sec-Fetch-Site": site, "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}, ctSubOrder, nil)
	if err != nil {
		return "", err
	}
	if leg.status != 200 {
		return "", fmt.Errorf("p.js %d", leg.status)
	}
	v, err := vm.LivePJSVersion(string(leg.body))
	if err != nil {
		return "", fmt.Errorf("p.js version: %w", err)
	}
	c.putVersion(ks, v)
	return v, nil
}

// ctVersion is one site's build, kept 10 minutes.
type ctVersion struct {
	v  string
	at time.Time
}

func (c *ctServer) getVersion(ks ctSite) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.versions[ks.Base]
	if !ok || time.Since(m.at) >= 10*time.Minute {
		return "", false
	}
	return m.v, true
}

func (c *ctServer) putVersion(ks ctSite, v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.versions == nil {
		c.versions = map[string]ctVersion{}
	}
	c.versions[ks.Base] = ctVersion{v: v, at: time.Now()}
}

// mfcKey: h and fc belong to one site, user agent and build.
func mfcKey(ks ctSite, userAgent, version string) string {
	return ks.Base + "|" + userAgent + "|" + version
}

func (c *ctServer) pickDevice(tag string) (*device, error) {
	if tag == "" || tag == "mix" {
		mix := []int{}
		for i := range c.s.devices {
			if c.s.devices[i].InMix {
				mix = append(mix, i)
			}
		}
		if len(mix) == 0 {
			return nil, fmt.Errorf("no device is in the mix")
		}
		return &c.s.devices[mix[(c.turn.Add(1)-1)%uint64(len(mix))]], nil
	}
	for i := range c.s.devices {
		if c.s.devices[i].Tag == tag {
			return &c.s.devices[i], nil
		}
	}
	return nil, fmt.Errorf("device %q is not one of GET /devices", tag)
}

// once runs one API-flow solve and returns the /ct answer (pass or not).
func (c *ctServer) once(ctx context.Context, ks ctSite, dev *device, proxy string) (map[string]any, error) {
	cl := <-c.pool
	defer func() { c.pool <- cl }()
	cl.SetCookieJar(tlsclient.NewCookieJar()) // fresh session, warm connections
	if err := c.setExit(cl, proxy); err != nil {
		return nil, err
	}
	if c.rate != nil { // pace /fp starts so one proxyless IP stays under Kasada's per-IP ceiling
		if err := c.rate.wait(ctx); err != nil {
			return nil, err
		}
	}
	began := time.Now()
	stages := map[string]int64{}
	pageURL, site, referer := sitePage(ks, dev)
	storage := ""
	if site == "cross-site" {
		storage = "active"
	}
	if c.page {
		leg, err := c.send(ctx, cl, dev, "GET", pageURL, map[string]string{"Accept": ctNavAccept,
			"Upgrade-Insecure-Requests": "1", "Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate",
			"Sec-Fetch-User": "?1", "Sec-Fetch-Dest": "document"}, ctNavOrder, nil)
		if err != nil {
			return nil, err
		}
		stages["page"] = leg.elapsed.Milliseconds()
	}
	version, err := c.buildVersion(ctx, cl, ks, dev, site, referer)
	if err != nil {
		return nil, err
	}
	fpURL := ks.Base + "/fp?x-kpsdk-v=" + version
	var trace ctLeg
	var traceErr, mfcErr error
	var mfcH, mfcFC string
	var mfcMS int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // same exit, in parallel with /fp
		defer wg.Done()
		trace, traceErr = c.send(ctx, cl, dev, "GET", "https://cloudflare.com/cdn-cgi/trace", map[string]string{"Accept": "*/*"}, nil, nil)
	}()
	go func() { // /mfc for x-kpsdk-h, also in parallel (cached per UA + build)
		defer wg.Done()
		mfcBegan := time.Now()
		mfcH, mfcFC, mfcErr = c.mfcFor(ctx, cl, ks, dev, version, site, referer)
		mfcMS = time.Since(mfcBegan).Milliseconds() // written to stages after wg.Wait: no shared map writes
	}()
	fp, err := c.send(ctx, cl, dev, "GET", fpURL, map[string]string{"Accept": ctNavAccept,
		"Upgrade-Insecure-Requests": "1", "Referer": referer, "Sec-Fetch-Site": site,
		"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Storage-Access": storage}, ctNavOrder, nil)
	fetchedAt := time.Now()
	if err != nil {
		wg.Wait()
		return nil, err
	}
	stages["fp"] = fp.elapsed.Milliseconds()
	if len(fp.body) == 0 {
		wg.Wait()
		return map[string]any{"error": fmt.Sprintf("/fp %d with an empty body (address refused?)", fp.status),
			"fp_status": fp.status, "ip_refused": fp.status == 429}, nil
	}
	req := solveRequest{Device: dev.Tag, PageURL: pageURL, FPURL: fpURL, FPBody: string(fp.body),
		FetchedAt: fetchedAt.Format(time.RFC3339Nano)}
	if m := ctIPSPattern.FindSubmatch(fp.body); m != nil {
		ref, _ := url.Parse(strings.ReplaceAll(string(m[1]), "&amp;", "&"))
		base, _ := url.Parse(fpURL)
		req.IPSURL = base.ResolveReference(ref).String()
		ips, err := c.send(ctx, cl, dev, "GET", req.IPSURL, map[string]string{"Accept": "*/*", "Referer": fpURL,
			"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script",
			"Sec-Fetch-Storage-Access": storage}, ctSubOrder, nil)
		if err != nil {
			wg.Wait()
			return nil, err
		}
		req.IPSBody, req.IPSDurationMS = string(ips.body), float64(ips.elapsed.Milliseconds())
		stages["ips"] = ips.elapsed.Milliseconds()
	}
	wg.Wait()
	stages["mfc"] = mfcMS
	if traceErr != nil {
		return nil, traceErr
	}
	req.TraceBody = string(trace.body)
	vmBegan := time.Now()
	solved, _, err := c.s.run(ctx, req)
	if err != nil {
		return nil, err
	}
	stages["vm"] = time.Since(vmBegan).Milliseconds()
	payload, _ := base64.StdEncoding.DecodeString(solved.Payload)
	headers := map[string]string{"Accept": "*/*", "Origin": "https://" + ks.FPHost, "Referer": fpURL,
		"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	for k, v := range solved.Headers {
		headers[k] = v
	}
	tl, err := c.send(ctx, cl, dev, "POST", solved.TLURL, headers, ctTLOrder, payload)
	if err != nil {
		return nil, err
	}
	stages["tl"] = tl.elapsed.Milliseconds()
	code := ctTLCode(tl.header.Get("x-kpsdk-r"))
	cookies := []string{}
	if u, err := url.Parse(ks.PageURL); err == nil {
		for _, ck := range cl.GetCookies(u) {
			cookies = append(cookies, ck.Name+"="+ck.Value)
		}
	}
	answer := map[string]any{}
	pass := code == 7 && tl.status == 200 && tl.header.Get("x-kpsdk-ct") != ""
	if pass {
		if mfcErr != nil {
			return nil, fmt.Errorf("/tl passed but /mfc failed, no x-kpsdk-h: %w", mfcErr)
		}
		domain := ks.FPHost
		if u, perr := url.Parse(pageURL); perr == nil && u.Hostname() != "" {
			domain = u.Hostname()
		}
		four, herr := ctFourHeaders(ctx, tl.header.Get("x-kpsdk-ct"), tl.header.Get("x-kpsdk-st"), mfcH, mfcFC, version, domain, time.Now())
		if herr != nil {
			return nil, fmt.Errorf("/tl passed but the four headers failed: %w", herr)
		}
		answer["headers"], answer["h"], answer["cd"] = four, four["x-kpsdk-h"], four["x-kpsdk-cd"]
	}
	stages["total"] = time.Since(began).Milliseconds()
	for k, v := range map[string]any{"ct": tl.header.Get("x-kpsdk-ct"), "st": tl.header.Get("x-kpsdk-st"),
		"v": version, "r_code": code, "pass": pass,
		"tl_status": tl.status, "tl_body": string(tl.body), "device": dev.Tag, "user_agent": dev.UserAgent,
		"accept_language": dev.AcceptLanguage, "client_hints": dev.ClientHints, "url": pageURL,
		"cookie": strings.Join(cookies, "; "), "ms": stages["total"], "stages_ms": stages} {
		answer[k] = v
	}
	return answer, nil
}

// solveToPass runs once(), retrying up to c.retries. On a pass it returns the
// full answer and status 200. status is 503 on an /fp refusal, else 502.
func (c *ctServer) solveToPass(r *http.Request, ks ctSite, dev *device, proxy string) (answer map[string]any, status int) {
	var last map[string]any
	for attempt := 0; attempt <= c.retries; attempt++ {
		a, err := c.once(r.Context(), ks, dev, proxy)
		if err != nil {
			last = map[string]any{"error": err.Error()}
		} else {
			last = a
			if a["pass"] == true {
				a["attempts"] = attempt + 1
				return a, 200
			}
			if a["ip_refused"] == true {
				return a, 503
			}
		}
		if r.Context().Err() != nil {
			return nil, 499
		}
	}
	return map[string]any{"error": "no passing ct", "last": last}, 502
}

func (c *ctServer) handle(w http.ResponseWriter, r *http.Request) {
	if slimOnly {
		c.token(w, r)
		return
	}
	call, err := ctCallInputs(r)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	ks, err := c.callSite(call.pageURL, call.fpURL)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	dev, err := c.pickDevice(call.device)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	answer, status := c.solveToPass(r, ks, dev, call.proxy)
	if status == 499 {
		return
	}
	writeJSON(w, status, answer)
}

// token is the share endpoint: on a pass it answers the four x-kpsdk headers
// (ct, cd, v, h), reload true and the user agent they belong to (user
// 2026-11-16: ct + reload; 2026-11-17: + the UA, then "all 4 headers"). No
// IP, cookies, hints or timing leak out. cd is single-use: one request. A failure is {"reload":false} so the
// caller never has to parse an error shape.
func (c *ctServer) token(w http.ResponseWriter, r *http.Request) {
	// TOKEN_KEY gates the share URL on its own, apart from API_KEY: the friend
	// adds ?key=<value> (or x-token-key). A tunnel makes /token public, so
	// without a key anyone who finds the URL can spend the home IP's budget.
	if c.shareKey != "" && r.URL.Query().Get("key") != c.shareKey && r.Header.Get("x-token-key") != c.shareKey {
		writeJSON(w, 401, map[string]any{"reload": false})
		return
	}
	call, err := ctCallInputs(r)
	if err != nil {
		writeJSON(w, 400, map[string]any{"reload": false, "error": err.Error()})
		return
	}
	ks, err := c.callSite(call.pageURL, call.fpURL)
	if err != nil {
		writeJSON(w, 400, map[string]any{"reload": false, "error": err.Error()})
		return
	}
	if proxyMissing(slimOnly, call.proxy, c.proxy) {
		writeJSON(w, 400, map[string]any{"reload": false, "error": "proxy is required: ?proxy=user:pass:host:port (or a proxy URL)"})
		return
	}
	dev, err := c.pickDevice(call.device)
	if err != nil {
		writeJSON(w, 400, map[string]any{"reload": false, "error": err.Error()})
		return
	}
	answer, status := c.solveToPass(r, ks, dev, call.proxy)
	if status == 499 {
		return
	}
	if status != 200 {
		// The slim exe answers only {"reload":false}; log why so the console
		// shows an IP refusal (503) vs no pass (502) vs the last solver error.
		reason, _ := json.Marshal(answer)
		log.Printf("solve failed: device %s status %d %s", dev.Tag, status, reason)
		writeJSON(w, status, map[string]any{"reload": false})
		return
	}
	writeJSON(w, 200, tokenAnswer(answer))
}

// proxyMissing: the one-file exe never solves from the host's own address
// (user 2026-11-21: "the user will also provide proxys that should only
// work"). A call there needs its own proxy, unless the operator fixed one
// with CT_PROXY. Docker and native builds keep the direct route.
func proxyMissing(slim bool, callProxy, fixedProxy string) bool {
	return slim && callProxy == "" && fixedProxy == ""
}

// tokenAnswer is what a passing /token call returns: the ct, its reload flag
// and the user agent it was solved with. The UA is needed, not a leak: the
// draw picks one of three devices and a ct is valid only with that device's
// user agent.
func tokenAnswer(answer map[string]any) map[string]any {
	out := map[string]any{"reload": true, "user_agent": answer["user_agent"]}
	four, _ := answer["headers"].(map[string]string)
	for _, k := range []string{"x-kpsdk-ct", "x-kpsdk-cd", "x-kpsdk-v", "x-kpsdk-h"} {
		out[k] = four[k]
	}
	return out
}

// ctCall is what one /ct or /token call asks for.
type ctCall struct {
	device, proxy  string
	pageURL, fpURL string // the site; fpURL "" = the CT_CONFIG site
}

// ctCallInputs reads a /ct or /token call: query (?device=&proxy=&fpUrl=
// &pageUrl=) or a JSON body with the same names. The proxy may be a URL or
// user:pass:host:port. It is never logged.
func ctCallInputs(r *http.Request) (ctCall, error) {
	q := r.URL.Query()
	call := ctCall{device: q.Get("device"), proxy: q.Get("proxy"), pageURL: q.Get("pageUrl"), fpURL: q.Get("fpUrl")}
	if r.Method == http.MethodPost {
		var body struct {
			Device  string `json:"device"`
			Proxy   string `json:"proxy"`
			PageURL string `json:"pageUrl"`
			FPURL   string `json:"fpUrl"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil && err != io.EOF {
			return ctCall{}, errors.New("body is not JSON: " + err.Error())
		}
		for _, p := range []struct {
			dst *string
			v   string
		}{{&call.device, body.Device}, {&call.proxy, body.Proxy},
			{&call.pageURL, body.PageURL}, {&call.fpURL, body.FPURL}} {
			if p.v != "" {
				*p.dst = p.v
			}
		}
	}
	call.pageURL, call.fpURL = strings.TrimSpace(call.pageURL), strings.TrimSpace(call.fpURL)
	if call.proxy = strings.TrimSpace(call.proxy); call.proxy != "" {
		var err error
		if call.proxy, err = ctProxyURL(call.proxy); err != nil {
			return ctCall{}, fmt.Errorf("proxy: %w", err)
		}
	}
	return call, nil
}

// ctSiteFromCall builds the site from what a call names: the site's /fp URL
// (any URL in that Kasada folder works: /fp, /tl, /p.js) and the page that
// embeds it. No pageUrl = the known page of that host, else the fp origin.
func ctSiteFromCall(pageURL, fpURL string) (ctSite, error) {
	u, err := url.Parse(fpURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ctSite{}, fmt.Errorf("fpUrl %q is not an https URL", fpURL)
	}
	dir := strings.TrimSuffix(path.Dir(u.Path), "/")
	if strings.HasSuffix(u.Path, "/") || strings.Count(dir, "/") < 2 {
		return ctSite{}, fmt.Errorf("fpUrl %q is not a Kasada URL (want https://<host>/<id>/<id>/fp)", fpURL)
	}
	if pageURL == "" {
		pageURL = defaultPageURL(fpURL)
	}
	if p, perr := url.Parse(pageURL); perr != nil || p.Host == "" || (p.Scheme != "https" && p.Scheme != "http") {
		return ctSite{}, fmt.Errorf("pageUrl %q is not a URL", pageURL)
	}
	base := "https://" + u.Host + dir
	return ctSite{PageURL: pageURL, FPHost: u.Hostname(), PJSURL: base + "/p.js", Base: base, HState: "01"}, nil
}

// callSite is the site of one call: the one its fpUrl names, else the
// CT_CONFIG site. The one-file exe has no CT_CONFIG site (user 2026-12-04:
// "no site will be default"), so there a call without fpUrl is refused.
func (c *ctServer) callSite(pageURL, fpURL string) (ctSite, error) {
	if fpURL != "" {
		return ctSiteFromCall(pageURL, fpURL)
	}
	if !c.hasSite {
		return ctSite{}, errors.New("site is required: send fpUrl (the site's /fp URL) and pageUrl (the page that embeds Kasada); this API has no default site")
	}
	return c.site, nil
}

// setExit points a pooled client at the exit of this solve. A caller proxy
// is used exactly as sent (the caller keeps that exit for its own requests);
// CT_PROXY gets a new session per solve; neither = direct. It always sets,
// so a client never carries the last caller's proxy into another solve.
func (c *ctServer) setExit(cl tlsclient.HttpClient, callerProxy string) error {
	exit := callerProxy
	if exit == "" && c.proxy != "" {
		exit = ctProxySession(c.proxy, ctNewSession())
	}
	if exit == cl.GetProxy() {
		return nil
	}
	if err := cl.SetProxy(exit); err != nil {
		return errors.New("proxy: cannot use it (want user:pass:host:port or a proxy URL)")
	}
	return nil
}

var ctProxySessField = regexp.MustCompile(`\bsess(ion)?-[A-Za-z0-9]+`)

// ctProxyURL turns a provider line into a proxy URL. Accepted: a URL
// (http://user:pass@host:port) or the bare user:pass:host:port form.
func ctProxyURL(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		parts := strings.Split(raw, ":")
		switch len(parts) {
		case 4:
			raw = "http://" + url.UserPassword(parts[0], parts[1]).String() + "@" + parts[2] + ":" + parts[3]
		case 2:
			raw = "http://" + raw
		default:
			return "", errors.New("want user:pass:host:port or a proxy URL")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("not a proxy URL")
	}
	return u.String(), nil
}

// ctProxySession stamps a new session id into the user name's sess-<id> /
// session-<id> field or a {session} placeholder, so every solve gets its own
// exit. A line with neither is returned as is (the gateway rotates or not).
func ctProxySession(proxy, session string) string {
	u, err := url.Parse(strings.ReplaceAll(proxy, "{session}", session))
	if err != nil || u.User == nil {
		return proxy
	}
	name := ctProxySessField.ReplaceAllStringFunc(u.User.Username(), func(f string) string {
		return f[:strings.Index(f, "-")+1] + session
	})
	if pass, ok := u.User.Password(); ok {
		u.User = url.UserPassword(name, pass)
	} else {
		u.User = url.User(name)
	}
	return u.String()
}

func ctNewSession() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	_, _ = crand.Read(b)
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}

// ctRate paces /fp starts to at most cpm per minute, so a proxyless home IP
// never crosses Kasada's per-IP request-rate ceiling (~250/min measured,
// remaining.md §11.82) and gets refused. Starts are spaced evenly: each solve
// waits for its slot. A cap applies whether or not a proxy is set.
type ctRate struct {
	cpm      int
	interval time.Duration
	mu       sync.Mutex
	next     time.Time
}

func newCTRate(cpm int) *ctRate {
	return &ctRate{cpm: cpm, interval: time.Minute / time.Duration(cpm)}
}

// wait blocks until this solve's evenly-spaced slot, or the context ends.
func (r *ctRate) wait(ctx context.Context) error {
	r.mu.Lock()
	now := time.Now()
	slot := r.next
	if slot.Before(now) {
		slot = now
	}
	r.next = slot.Add(r.interval)
	r.mu.Unlock()
	d := time.Until(slot)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
