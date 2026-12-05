package main

// Catmouse-shaped routes (https://catmouse.ai/reference.html), so a client
// written for that API works here with only the base URL changed:
//
//	POST /Solver/solve  {ipsBody, ipsUrl, ctToken, kpsdkV, tz, ...}  (flat)
//	                    {kasadaRequest:{site, version, ips, ipsUrl, ctHeader, Timezone, ...}}
//	  -> {success, payload, ctHeader, dtHeader, imHeader, ...}
//	POST /Solver/cd     {host, platform, ct}
//	  -> {success, host, platform, cd, headers}
//
// Two things differ from catmouse and are reported in the answer:
//   - the body is measured per device, so the user agent is ours. The answer
//     names the one to use (userAgent, acceptLanguage, clientHints); a caller
//     user agent only picks the nearest device.
//   - sso serves its challenge inline in /fp (no ips.js): send fpUrl + fpBody.

import (
	"compress/gzip"

	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/andybalholm/brotli"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	tlsclient "github.com/bogdanfinn/tls-client"
)

type cmSolveRequest struct {
	// Flat shape.
	IPSBody        string `json:"ipsBody"`
	IPSURL         string `json:"ipsUrl"`
	CTToken        string `json:"ctToken"`
	KpsdkV         string `json:"kpsdkV"`
	TZ             string `json:"tz"`
	AcceptLanguage string `json:"acceptLanguage"`
	UserAgent      string `json:"userAgent"`
	// Ours, optional: a device tag, and the /fp page for inline-challenge sites.
	Device    string `json:"device"`
	FPURL     string `json:"fpUrl"`
	FPBody    string `json:"fpBody"`
	PageURL   string `json:"pageUrl"`
	TraceBody string `json:"traceBody"`
	// base64 of the big bodies, decoded over the plain field when set.
	FPBodyB64    string `json:"fpBodyB64"`
	IPSBodyB64   string `json:"ipsBodyB64"`
	TraceBodyB64 string `json:"traceBodyB64"`
	// Envelope shape.
	KasadaRequest *struct {
		Site      string `json:"site"`
		Version   string `json:"version"`
		IPS       string `json:"ips"` // base64 of the ips.js bytes
		IPSURL    string `json:"ipsUrl"`
		CTHeader  string `json:"ctHeader"`
		UserAgent string `json:"userAgent"`
		Language  string `json:"language"`
		Timezone  string `json:"Timezone"`
	} `json:"kasadaRequest"`
}

type cmSolveResponse struct {
	Success  bool   `json:"success"`
	Payload  string `json:"payload"`
	CTHeader string `json:"ctHeader"`
	DTHeader string `json:"dtHeader"`
	IMHeader string `json:"imHeader"`
	GenPath  string `json:"genPath"`
	// Beyond catmouse: where to post, the build, and the browser to be.
	KpsdkV         string            `json:"kpsdkV"`
	TLURL          string            `json:"tlUrl"`
	Device         string            `json:"device"`
	UserAgent      string            `json:"userAgent"`
	AcceptLanguage string            `json:"acceptLanguage"`
	ClientHints    map[string]string `json:"clientHints"`
	ElapsedMS      int64             `json:"elapsedMs"`
}

// deviceForUA picks the pool device a caller user agent is closest to: the
// exact one, else by family (Android, Edge), else the first.
func deviceForUA(devices []device, ua string) string {
	if len(devices) == 0 {
		return ""
	}
	for _, d := range devices {
		if d.UserAgent == ua {
			return d.Tag
		}
	}
	for _, d := range devices {
		switch {
		case strings.Contains(ua, "Android") && d.Mobile:
			return d.Tag
		case strings.Contains(ua, "Edg/") && strings.Contains(d.UserAgent, "Edg/"):
			return d.Tag
		}
	}
	return devices[0].Tag
}

// toSolve turns either catmouse shape into our solve request.
func (c *cmSolveRequest) toSolve(devices []device) (solveRequest, error) {
	for _, b := range []struct {
		name string
		b64  string
		dst  *string
	}{{"fpBodyB64", c.FPBodyB64, &c.FPBody}, {"ipsBodyB64", c.IPSBodyB64, &c.IPSBody}, {"traceBodyB64", c.TraceBodyB64, &c.TraceBody}} {
		if b.b64 == "" {
			continue
		}
		raw, err := decodeB64Loose(b.b64)
		if err != nil {
			return solveRequest{}, errors.New(b.name + " is not base64")
		}
		*b.dst = string(raw)
	}
	c.FPBody, c.IPSBody = unpackBody(c.FPBody), unpackBody(c.IPSBody)
	if c.IPSBody == "" && c.FPBody != "" && !strings.Contains(c.FPBody, "KPSDK") && !strings.Contains(c.FPBody, "ips.js") {
		return solveRequest{}, fmt.Errorf("fpBody has no Kasada challenge (%d bytes, starts %q): the /fp fetch was refused or its body was not passed on; send the raw /fp response body", len(c.FPBody), headOf(c.FPBody, 80))
	}
	if k := c.KasadaRequest; k != nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.IPS))
		if err != nil {
			return solveRequest{}, errors.New("kasadaRequest.ips is not base64")
		}
		c.IPSBody, c.IPSURL, c.CTToken, c.KpsdkV = string(raw), k.IPSURL, k.CTHeader, k.Version
		c.TZ, c.UserAgent, c.AcceptLanguage = k.Timezone, k.UserAgent, k.Language
	}
	if c.TZ == "" && c.TraceBody == "" {
		return solveRequest{}, errors.New("missing geo: tz (IANA zone of your exit) is required")
	}
	if c.IPSBody == "" && c.FPBody == "" {
		return solveRequest{}, errors.New("ipsBody is required (inline-challenge sites: fpUrl and fpBody)")
	}
	if c.Device == "" {
		c.Device = deviceForUA(devices, c.UserAgent)
	}
	return solveRequest{Device: c.Device, PageURL: c.PageURL, FPURL: c.FPURL, FPBody: c.FPBody,
		IPSURL: c.IPSURL, IPSBody: c.IPSBody, TraceBody: c.TraceBody, TZ: c.TZ}, nil
}

func cmFail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"success": false, "error": msg})
}

// cmBody reads a JSON body, gzip or plain.
func cmBody(r *http.Request, limit int64, v any) error {
	var body io.Reader = io.LimitReader(r.Body, limit)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return errors.New("body is not gzip: " + err.Error())
		}
		body = io.LimitReader(zr, limit)
	}
	if err := json.NewDecoder(body).Decode(v); err != nil {
		return errors.New("body is not JSON: " + err.Error())
	}
	return nil
}

// cmSolve answers POST /Solver/solve.
func (s *server) cmSolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		cmFail(w, 405, "POST only")
		return
	}
	if s.pending.Add(1) > s.limit {
		s.pending.Add(-1)
		w.Header().Set("Retry-After", "1")
		cmFail(w, 503, "busy: every VM slot and queue place is taken, retry")
		return
	}
	defer s.pending.Add(-1)
	var in cmSolveRequest
	if err := cmBody(r, 8<<20, &in); err != nil {
		cmFail(w, 400, err.Error())
		return
	}
	req, err := in.toSolve(s.devices)
	if err != nil {
		cmFail(w, 400, err.Error())
		return
	}
	began := time.Now()
	out, status, err := s.run(r.Context(), req)
	if err != nil {
		cmFail(w, status, err.Error())
		return
	}
	ct := out.Headers["x-kpsdk-ct"]
	if ct == "" {
		ct = in.CTToken
	}
	version := out.Headers["x-kpsdk-v"]
	if version == "" {
		version = in.KpsdkV
	}
	writeJSON(w, 200, cmSolveResponse{Success: true, Payload: out.Payload, CTHeader: ct,
		DTHeader: out.Headers["x-kpsdk-dt"], IMHeader: out.Headers["x-kpsdk-im"], GenPath: "offline-chrome",
		KpsdkV: version, TLURL: out.TLURL, Device: out.Device, UserAgent: out.UserAgent,
		AcceptLanguage: out.AcceptLanguage, ClientHints: out.ClientHints, ElapsedMS: time.Since(began).Milliseconds()})
}

type cmCDRequest struct {
	Host     string `json:"host"`
	Platform string `json:"platform"`
	CT       string `json:"ct"`
	// Optional. Left out, the API supplies them: st = now, and h, fc and the
	// build from this container's site (cached, not per session).
	ST        string `json:"st"`
	H         string `json:"h"`
	FC        string `json:"fc"`
	Version   string `json:"version"`
	KpsdkV    string `json:"kpsdkV"`
	Device    string `json:"device"`
	UserAgent string `json:"userAgent"`
	// The site, for an API with no default one (the exe): its /fp or /tl URL.
	FPURL   string `json:"fpUrl"`
	TLURL   string `json:"tlUrl"`
	PageURL string `json:"pageUrl"`
}

// cmCD answers POST /Solver/cd: one fresh x-kpsdk-cd for one protected
// request. Single use; ask right before the request.
func (s *server) cmCD(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		cmFail(w, 405, "POST only")
		return
	}
	var req cmCDRequest
	if err := cmBody(r, 1<<16, &req); err != nil {
		cmFail(w, 400, err.Error())
		return
	}
	if req.Platform == "" {
		req.Platform = "web"
	}
	if req.Version == "" {
		req.Version = req.KpsdkV
	}
	switch {
	case req.Host == "":
		cmFail(w, 400, "host is required")
		return
	case len(req.CT) < 16:
		cmFail(w, 400, "ct is required (x-kpsdk-ct of the session, at least 16 characters)")
		return
	case req.Platform != "web":
		cmFail(w, 422, "cd_platform_unproven: only platform web")
		return
	}
	if req.H == "" || req.Version == "" {
		if s.ct == nil {
			cmFail(w, 400, "h and version are required (this API runs without site access)")
			return
		}
		if req.Device == "" {
			req.Device = deviceForUA(s.devices, req.UserAgent)
		}
		dev, err := s.ct.pickDevice(req.Device)
		if err != nil {
			cmFail(w, 400, err.Error())
			return
		}
		fp := req.FPURL
		if fp == "" {
			fp = req.TLURL
		}
		ks, err := s.ct.callSite(req.PageURL, fp)
		if err != nil {
			cmFail(w, 400, err.Error()+" (or send h, fc and version yourself)")
			return
		}
		// A site the call names is the caller's claim; only the default site is matched against host.
		version, h, fc, err := s.ct.cdInputs(r.Context(), ks, dev, req.Host, fp == "")
		if err != nil {
			cmFail(w, 502, err.Error())
			return
		}
		if req.Version == "" {
			req.Version = version
		}
		if req.H == "" {
			req.H, req.FC = h, fc
		}
	}
	now := time.Now()
	if req.ST == "" {
		req.ST = strconv.FormatInt(now.UnixMilli(), 10)
	}
	four, err := ctFourHeaders(r.Context(), req.CT, req.ST, req.H, req.FC, req.Version, req.Host, now)
	if err != nil {
		cmFail(w, 422, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "host": req.Host, "platform": req.Platform,
		"cd": four["x-kpsdk-cd"], "headers": four})
}

// sitePage is the page a device loads on this site, and how a request from
// it to fp_host looks (Sec-Fetch-Site, Referer). The phone uses m.twitch.tv.
func sitePage(ks ctSite, dev *device) (pageURL, site, referer string) {
	pageURL = ks.PageURL
	if dev.Mobile {
		if u, err := url.Parse(pageURL); err == nil && u.Host == "www.twitch.tv" {
			u.Host = "m.twitch.tv"
			pageURL = u.String()
		}
	}
	site, referer = ctSiteRelation(pageURL, ks.FPHost)
	return pageURL, site, referer
}

// cdInputs gives the build, h and fc a cd proof for host needs. They are
// bound to the host, user agent and build, not to a session, so one fetch
// serves every caller for minutes (buildVersion 10, mfcFor 5).
func (c *ctServer) cdInputs(ctx context.Context, ks ctSite, dev *device, host string, matchHost bool) (version, h, fc string, err error) {
	pageURL, site, referer := sitePage(ks, dev)
	known := []string{ks.FPHost}
	for _, raw := range []string{ks.PageURL, pageURL} {
		if u, perr := url.Parse(raw); perr == nil {
			known = append(known, u.Hostname())
		}
	}
	match := false
	for _, k := range known {
		match = match || strings.EqualFold(k, host)
	}
	if matchHost && !match {
		return "", "", "", fmt.Errorf("host %s is not this API's site (%s): send h, fc and version yourself", host, known[1])
	}
	cl := <-c.pool
	defer func() { c.pool <- cl }()
	cl.SetCookieJar(tlsclient.NewCookieJar())
	if err = c.setExit(cl, ""); err != nil {
		return "", "", "", err
	}
	if version, err = c.buildVersion(ctx, cl, ks, dev, site, referer); err != nil {
		return "", "", "", err
	}
	h, fc, err = c.mfcFor(ctx, cl, ks, dev, version, site, referer)
	return version, h, fc, err
}

// decodeB64Loose reads base64 the way HTTP clients send it: wrapped lines,
// missing padding, or the URL alphabet.
func decodeB64Loose(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\r' || r == '\n' || r == '\t' {
			return -1
		}
		return r
	}, s)
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// unpackBody undoes a gzip or brotli body a client passed on still compressed.
func unpackBody(s string) string {
	if len(s) < 2 {
		return s
	}
	var r io.Reader
	if s[0] == 0x1f && s[1] == 0x8b {
		zr, err := gzip.NewReader(strings.NewReader(s))
		if err != nil {
			return s
		}
		r = zr
	} else if looksBinary(s[:min(len(s), 64)]) {
		r = brotli.NewReader(strings.NewReader(s))
	} else {
		return s
	}
	out, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil || len(out) == 0 {
		return s
	}
	return string(out)
}

// headOf is the first n bytes of s, for an error message.
func headOf(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// looksBinary: a control byte that text, HTML or JS never starts with.
func looksBinary(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x09 || (c > 0x0d && c < 0x20) {
			return true
		}
	}
	return false
}
