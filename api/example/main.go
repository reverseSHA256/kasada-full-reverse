// example: a caller of solve-api. It does every request to the site itself
// (this process's own address), asks the API only for the /tl body, and
// prints Kasada's verdict.
//
//	go run ./example -api http://127.0.0.1:8088 -device mac
//
// Flags: -page (site page), -fp (the /fp URL), -proxy (optional, for the
// site legs only; the API is always called directly).
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

func main() {
	api := flag.String("api", "http://127.0.0.1:8088", "solve-api base URL")
	key := flag.String("key", "", "x-api-key, if the API wants one")
	tag := flag.String("device", "mix", "device tag from GET /devices, or mix: a random one per run")
	page := flag.String("page", "", "page that embeds Kasada (default: twitch, the mobile site for a mobile device)")
	fpURL := flag.String("fp", "https://k.twitchcdn.net/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/fp?x-kpsdk-v=j-1.2.1001", "/fp URL (name the live build)")
	zip := flag.Bool("gzip", false, "gzip the /solve request (use it when the API is not on this machine)")
	proxy := flag.String("proxy", "", "proxy URL for the site legs")
	tz := flag.String("tz", "", "IANA zone of your exit (optional; default: from the trace country)")
	flat := flag.Bool("flat", false, "send only ipsUrl + ipsBody + tz (needs -tz); the API rebuilds the /fp page")
	cm := flag.Bool("cm", false, "use the catmouse routes: /Solver/solve and /Solver/cd {host, platform, ct} (needs -tz)")
	flag.Parse()
	started := time.Now()

	call := func(method, path string, in, out any) {
		var body io.Reader
		if in != nil {
			raw, _ := json.Marshal(in)
			if *zip {
				var packed bytes.Buffer
				zw, _ := gzip.NewWriterLevel(&packed, gzip.BestSpeed)
				_, _ = zw.Write(raw)
				_ = zw.Close()
				raw = packed.Bytes()
			}
			body = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, *api+path, body)
		if in != nil && *zip {
			req.Header.Set("Content-Encoding", "gzip")
		}
		req.Header.Set("x-api-key", *key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			log.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
		}
		if err = json.Unmarshal(raw, out); err != nil {
			log.Fatal(err)
		}
	}
	var devices []struct {
		Tag, UserAgent, AcceptLanguage string
		Mobile, InMix                  bool
		ClientHints                    map[string]string
	}
	call("GET", "/devices", nil, &devices)
	// mix draws only from the devices the pool marks inMix.
	dev := devices[0]
	if mix := slices.DeleteFunc(slices.Clone(devices), func(d struct {
		Tag, UserAgent, AcceptLanguage string
		Mobile, InMix                  bool
		ClientHints                    map[string]string
	}) bool {
		return !d.InMix
	}); len(mix) > 0 {
		dev = mix[rand.Intn(len(mix))]
	}
	if *tag != "mix" {
		found := false
		for _, d := range devices {
			if d.Tag == *tag {
				dev, found = d, true
			}
		}
		if !found {
			log.Fatalf("device %q is not one of GET /devices", *tag)
		}
	}
	if *page == "" {
		*page = "https://www.twitch.tv/"
		if dev.Mobile {
			*page = "https://m.twitch.tv/"
		}
	}

	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{}
	if *proxy != "" {
		u, err := url.Parse(*proxy)
		if err != nil {
			log.Fatal(err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	site := &http.Client{Jar: jar, Transport: transport, Timeout: 30 * time.Second}
	// fetch is one site request. A body that stops early is an error, not a
	// short answer: proxies cut large downloads (ips.js) mid-stream.
	fetch := func(method, target string, headers map[string]string, body []byte) (*http.Response, []byte, time.Duration, error) {
		req, _ := http.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set("User-Agent", dev.UserAgent)
		req.Header.Set("Accept-Language", dev.AcceptLanguage)
		for k, v := range dev.ClientHints {
			req.Header.Set(k, v)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		began := time.Now()
		resp, err := site.Do(req)
		if err != nil {
			return nil, nil, time.Since(began), err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		return resp, raw, time.Since(began), err
	}
	get := func(method, target string, headers map[string]string, body []byte) (*http.Response, []byte, time.Duration) {
		req, _ := http.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set("User-Agent", dev.UserAgent)
		req.Header.Set("Accept-Language", dev.AcceptLanguage)
		for k, v := range dev.ClientHints {
			req.Header.Set(k, v)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		began := time.Now()
		resp, err := site.Do(req)
		if err != nil {
			log.Fatalf("%s %s: %v", method, target, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp, raw, time.Since(began)
	}
	origin := func(u string) string { p, _ := url.Parse(u); return p.Scheme + "://" + p.Host }

	// 1. /fp: the challenge document and the first x-kpsdk-ct.
	fpResp, fpBody, _ := get("GET", *fpURL, map[string]string{"Referer": origin(*page) + "/", "Accept": "text/html,*/*;q=0.8"}, nil)
	fetchedAt := time.Now()
	fmt.Printf("fp   %d  %d B  r=%s\n", fpResp.StatusCode, len(fpBody), fpResp.Header.Get("x-kpsdk-r"))
	if len(fpBody) == 0 {
		log.Fatal("/fp gave no challenge (this address is refused or the URL is stale)")
	}
	// 2. ips.js, when the document names one.
	var ipsURL string
	var ipsBody []byte
	var took time.Duration
	if m := regexp.MustCompile(`src="([^"]*ips\.js[^"]*)"`).FindSubmatch(fpBody); m != nil {
		ref, _ := url.Parse(strings.ReplaceAll(string(m[1]), "&amp;", "&"))
		base, _ := url.Parse(*fpURL)
		ipsURL = base.ResolveReference(ref).String()
		// A whole ips.js is one call ending "})();". Fetch again on a short read.
		for try := 1; ; try++ {
			resp, raw, d, err := fetch("GET", ipsURL, map[string]string{"Referer": *fpURL, "Accept": "*/*"}, nil)
			whole := err == nil && strings.HasSuffix(strings.TrimSpace(string(raw)), "})();")
			if whole {
				ipsBody, took = raw, d
				fmt.Printf("ips  %d  %d B  %v\n", resp.StatusCode, len(raw), d.Round(time.Millisecond))
				break
			}
			fmt.Printf("ips  try %d cut short: %d B, err %v\n", try, len(raw), err)
			if try == 4 {
				log.Fatal("ips.js never arrived whole through this proxy")
			}
		}
	}
	// 3. The trace, through the same exit.
	_, trace, _ := get("GET", "https://cloudflare.com/cdn-cgi/trace", nil, nil)

	// 4. The API: no network on its side.
	var solved struct {
		Payload, TLURL string
		Headers        map[string]string
		PayloadBytes   int
		ElapsedMS      int64
	}
	if *cm {
		// The catmouse shape: ips.js + ct + tz (an inline site sends its /fp page).
		var out struct {
			Payload, CTHeader, DTHeader, IMHeader, KpsdkV, TLURL string
			ElapsedMS                                            int64
		}
		body := map[string]any{"ipsBody": string(ipsBody), "ipsUrl": ipsURL, "ctToken": fpResp.Header.Get("x-kpsdk-ct"),
			"tz": *tz, "userAgent": dev.UserAgent}
		if ipsURL == "" {
			body = map[string]any{"fpUrl": *fpURL, "fpBody": string(fpBody), "tz": *tz, "userAgent": dev.UserAgent}
		}
		call("POST", "/Solver/solve", body, &out)
		raw, _ := base64.StdEncoding.DecodeString(out.Payload)
		solved.Payload, solved.TLURL, solved.PayloadBytes, solved.ElapsedMS = out.Payload, out.TLURL, len(raw), out.ElapsedMS
		solved.Headers = map[string]string{"x-kpsdk-ct": out.CTHeader, "x-kpsdk-dt": out.DTHeader, "x-kpsdk-im": out.IMHeader, "x-kpsdk-v": out.KpsdkV}
	} else if *flat && ipsURL != "" {
		call("POST", "/solve", map[string]any{"device": dev.Tag, "ipsUrl": ipsURL, "ipsBody": string(ipsBody), "tz": *tz}, &solved)
	} else if *flat {
		// sso: the challenge is inline in /fp, so there is no ips.js; the easy
		// call is fpUrl + fpBody + tz (no trace, no pageUrl).
		call("POST", "/solve", map[string]any{"device": dev.Tag, "fpUrl": *fpURL, "fpBody": string(fpBody), "tz": *tz}, &solved)
	} else {
		call("POST", "/solve", map[string]any{
			"device": dev.Tag, "pageUrl": *page, "fpUrl": *fpURL, "fpBody": string(fpBody),
			"ipsUrl": ipsURL, "ipsBody": string(ipsBody), "traceBody": string(trace),
			"fetchedAt": fetchedAt.Format(time.RFC3339Nano), "ipsDurationMs": float64(took.Milliseconds()), "tz": *tz,
		}, &solved)
	}
	fmt.Printf("api  payload %d B in %d ms\n", solved.PayloadBytes, solved.ElapsedMS)

	// 5. /tl: Kasada's verdict is the first byte of x-kpsdk-r (7 = pass).
	payload, _ := base64.StdEncoding.DecodeString(solved.Payload)
	headers := map[string]string{"Origin": origin(*fpURL), "Referer": *fpURL, "Accept": "*/*"}
	for k, v := range solved.Headers {
		headers[k] = v
	}
	tlResp, tlBody, _ := get("POST", solved.TLURL, headers, payload)
	r := tlResp.Header.Get("x-kpsdk-r")
	code := -1
	if i := strings.Index(r, "-"); i >= 0 {
		if raw, err := base64.RawStdEncoding.DecodeString(r[i+1:]); err == nil && len(raw) > 0 {
			code = int(raw[0])
		} else if raw, err := base64.RawURLEncoding.DecodeString(r[i+1:]); err == nil && len(raw) > 0 {
			code = int(raw[0])
		}
	}
	fmt.Printf("tl   dev=%-5s %d  body %q  r=%s  code=%d  %s  total=%dms api=%dms\n", dev.Tag, tlResp.StatusCode, tlBody, r, code,
		map[bool]string{true: "PASS", false: "NOT PASSED"}[code == 7], time.Since(started).Milliseconds(), solved.ElapsedMS)
	if code != 7 {
		return
	}
	if *cm {
		// 6 (catmouse): host, platform and ct are all the API needs.
		var cd struct {
			Success bool
			CD      string
			Headers map[string]string
		}
		u, _ := url.Parse(*page)
		call("POST", "/Solver/cd", map[string]any{"host": u.Hostname(), "platform": "web", "ct": tlResp.Header.Get("x-kpsdk-ct"), "userAgent": dev.UserAgent,
			"fpUrl": *fpURL, "pageUrl": *page}, &cd)
		fmt.Printf("cd   success=%v  x-kpsdk-ct %d  x-kpsdk-cd %d  x-kpsdk-v %s  x-kpsdk-h %d (lengths)\n", cd.Success,
			len(cd.Headers["x-kpsdk-ct"]), len(cd.Headers["x-kpsdk-cd"]), cd.Headers["x-kpsdk-v"], len(cd.Headers["x-kpsdk-h"]))
		return
	}
	// 6. The four request headers: h from our own GET /mfc, cd from the API.
	fp, _ := url.Parse(*fpURL)
	version := solved.Headers["x-kpsdk-v"]
	// The live build is the one the served ips.js URL names; -fp may be older.
	if u, err := url.Parse(ipsURL); err == nil && u.Query().Get("x-kpsdk-v") != "" {
		version = u.Query().Get("x-kpsdk-v")
	}
	page0, _ := url.Parse(*page)
	mfcURL := strings.TrimSuffix(fp.Scheme+"://"+fp.Host+fp.Path, "/fp") + "/mfc"
	mfcHeaders := map[string]string{"Accept": "*/*", "x-kpsdk-v": version, "x-kpsdk-h": "01", "Referer": *page,
		"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	cross := page0.Hostname() != fp.Hostname()
	if cross {
		// A cross-site page: the browser sends a preflight, then the GET with Origin.
		mfcHeaders["Origin"], mfcHeaders["Referer"], mfcHeaders["Sec-Fetch-Site"] = origin(*page), origin(*page)+"/", "cross-site"
	}
	// /mfc is small: a hung exit should cost 10 s, not the 30 s a download gets.
	site.Timeout = 10 * time.Second
	var mfcResp *http.Response
	for try := 1; ; try++ {
		var err error
		if cross {
			_, _, _, err = fetch("OPTIONS", mfcURL, map[string]string{"Accept": "*/*", "Access-Control-Request-Method": "GET",
				"Access-Control-Request-Headers": "x-kpsdk-h,x-kpsdk-v", "Origin": origin(*page), "Referer": origin(*page) + "/",
				"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, nil)
		}
		if err == nil {
			mfcResp, _, _, err = fetch("GET", mfcURL, mfcHeaders, nil)
		}
		if err == nil && mfcResp.Header.Get("x-kpsdk-h") != "" {
			break
		}
		status := 0
		if mfcResp != nil {
			status = mfcResp.StatusCode
		}
		fmt.Printf("mfc  try %d failed: status %d, err %v\n", try, status, err)
		if try == 4 {
			log.Fatal("/mfc gave no x-kpsdk-h through this proxy")
		}
	}
	four := map[string]string{}
	call("POST", "/cd", map[string]any{"ct": tlResp.Header.Get("x-kpsdk-ct"), "st": tlResp.Header.Get("x-kpsdk-st"),
		"h": mfcResp.Header.Get("x-kpsdk-h"), "fc": mfcResp.Header.Get("x-kpsdk-fc"), "version": version, "host": page0.Hostname()}, &four)
	fmt.Printf("cd   mfc=%d  x-kpsdk-ct %d  x-kpsdk-cd %d  x-kpsdk-v %s  x-kpsdk-h %d (lengths)\n", mfcResp.StatusCode,
		len(four["x-kpsdk-ct"]), len(four["x-kpsdk-cd"]), four["x-kpsdk-v"], len(four["x-kpsdk-h"]))
}
