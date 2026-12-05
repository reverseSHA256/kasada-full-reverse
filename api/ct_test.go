package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLoadCTSiteSSO(t *testing.T) {
	site, err := loadCTSite("../config/sso.json")
	if err != nil {
		t.Fatal(err)
	}
	if site.FPHost != "sso.secureserver.net" || site.Base != "https://sso.secureserver.net/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3" {
		t.Fatalf("site = %+v", site)
	}
}

func TestCTSiteRelation(t *testing.T) {
	if s, r := ctSiteRelation("https://sso.secureserver.net/login?a=1", "sso.secureserver.net"); s != "same-origin" || r != "https://sso.secureserver.net/login?a=1" {
		t.Fatalf("sso: %s %s", s, r)
	}
	if s, r := ctSiteRelation("https://www.twitch.tv/", "k.twitchcdn.net"); s != "cross-site" || r != "https://www.twitch.tv/" {
		t.Fatalf("twitch: %s %s", s, r)
	}
}

func TestCTTLCode(t *testing.T) {
	// 1-BwYFTEQ seen live on a pass: first byte 7.
	if c := ctTLCode("1-BwYFTEQ"); c != 7 {
		t.Fatalf("code = %d", c)
	}
	if c := ctTLCode(""); c != -1 {
		t.Fatalf("empty code = %d", c)
	}
}

func TestCTDecodeGzipAndEmpty(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte("hello"))
	_ = zw.Close()
	if out, err := ctDecode("gzip", b.Bytes()); err != nil || string(out) != "hello" {
		t.Fatalf("gzip: %q %v", out, err)
	}
	if out, err := ctDecode("br", nil); err != nil || len(out) != 0 {
		t.Fatalf("empty br: %q %v", out, err)
	}
}

// The draw (round robin) takes only the devices the pool marks inMix; a device out
// of the mix (the Mac since 2026-11-17) still answers when asked by tag.
func TestPickDeviceMixSkipsDevicesOutOfTheMix(t *testing.T) {
	c := &ctServer{s: &server{devices: []device{
		{Tag: "mac"}, {Tag: "phone", InMix: true}, {Tag: "edge", InMix: true},
	}}}
	seen := map[string]int{}
	for i := 0; i < 300; i++ {
		for _, tag := range []string{"", "mix"} {
			dev, err := c.pickDevice(tag)
			if err != nil {
				t.Fatal(err)
			}
			seen[dev.Tag]++
		}
	}
	if seen["mac"] != 0 || seen["phone"] < 150 || seen["edge"] < 150 {
		t.Fatalf("mix must be phone and edge only: %v", seen)
	}
	if dev, err := c.pickDevice("mac"); err != nil || dev.Tag != "mac" {
		t.Fatalf("a named device must still be picked: %v %v", dev, err)
	}
	if _, err := c.pickDevice("nokia"); err == nil {
		t.Fatal("an unknown tag must be refused")
	}
}

// The server takes 150 calls at once by default on every route (user,
// 2026-11-18: "150 threads default"; was 64): /ct and /token through
// CT_POOL, POST /solve through slots + queue. VMs at once stay one per core.
func TestDefaultQueueGivesSixtyFourInFlight(t *testing.T) {
	for _, slots := range []int{4, 15, 32} {
		if got := slots + defaultQueue(slots); got != defaultInFlight {
			t.Fatalf("slots %d: in flight %d, want %d", slots, got, defaultInFlight)
		}
	}
	// More cores than 150: never a negative queue, every slot still usable.
	if got := defaultQueue(160); got != 0 {
		t.Fatalf("slots 160: queue %d, want 0", got)
	}
	if defaultInFlight != 150 {
		t.Fatalf("defaultInFlight = %d, want 150", defaultInFlight)
	}
}

// /token answers the four x-kpsdk headers a protected request carries, the
// reload flag and the user agent they were solved with (user, 2026-11-17:
// "rather than ct get all 4 headers back"). Nothing else leaves: no cookies,
// timings, hints or the device tag.
func TestTokenAnswerCarriesTheFourHeadersAndTheUserAgent(t *testing.T) {
	four := map[string]string{"x-kpsdk-ct": "0abc", "x-kpsdk-cd": `{"workTime":1}`, "x-kpsdk-v": "j-1.2.992", "x-kpsdk-h": "h1"}
	got := tokenAnswer(map[string]any{
		"ct": "0abc", "headers": four, "user_agent": "Mozilla/5.0 (X)", "st": "1", "cookie": "a=b", "device": "edge",
		"client_hints": map[string]string{"sec-ch-ua": "x"}, "stages_ms": map[string]int64{"vm": 1},
	})
	want := map[string]any{"x-kpsdk-ct": "0abc", "x-kpsdk-cd": `{"workTime":1}`, "x-kpsdk-v": "j-1.2.992",
		"x-kpsdk-h": "h1", "reload": true, "user_agent": "Mozilla/5.0 (X)"}
	if len(got) != len(want) {
		t.Fatalf("token answer = %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("token[%s] = %v, want %v (all: %v)", k, got[k], v, got)
		}
	}
}

// ctFourHeaders builds the protected-request headers the way the solver does
// (vm.BuildHeaders, qdw 10, xqn 2): ct and h echoed, v the build, cd a fresh
// proof keyed to that ct and the /tl st. Two calls give two different cd
// (fresh id), because a cd is single-use.
func TestCTFourHeadersBuildsAFreshProof(t *testing.T) {
	ct := "02abcdefghijklmnopqrstuvwxyz0123456789"
	now := time.UnixMilli(1794852993000)
	a, err := ctFourHeaders(context.Background(), ct, "1794852990000", "h1", "", "j-1.2.992", "sso.secureserver.net", now)
	if err != nil {
		t.Fatal(err)
	}
	if a["x-kpsdk-ct"] != ct || a["x-kpsdk-h"] != "h1" || a["x-kpsdk-v"] != "j-1.2.992" {
		t.Fatalf("echoed headers wrong: %v", a)
	}
	var cd struct {
		WorkTime float64  `json:"workTime"`
		ID       string   `json:"id"`
		Answers  []uint64 `json:"answers"`
		ST       float64  `json:"st"`
	}
	if err = json.Unmarshal([]byte(a["x-kpsdk-cd"]), &cd); err != nil {
		t.Fatalf("cd is not the proof JSON: %q %v", a["x-kpsdk-cd"], err)
	}
	if len(cd.ID) != 32 || len(cd.Answers) == 0 || cd.ST != 1794852990000 {
		t.Fatalf("cd = %+v", cd)
	}
	b, err := ctFourHeaders(context.Background(), ct, "1794852990000", "h1", "", "j-1.2.992", "sso.secureserver.net", now)
	if err != nil || b["x-kpsdk-cd"] == a["x-kpsdk-cd"] {
		t.Fatalf("second cd must differ (fresh id): %v", err)
	}
	if _, err = ctFourHeaders(context.Background(), "", "1", "h1", "", "j-1.2.992", "x", now); err == nil {
		t.Fatal("no ct must be refused")
	}
}

// No device = strict rotation over every device in the mix, in pool order.
func TestPickDeviceRotates(t *testing.T) {
	c := &ctServer{s: &server{devices: []device{
		{Tag: "mac", InMix: true}, {Tag: "phone", InMix: true}, {Tag: "edge", InMix: true},
	}}}
	want := []string{"mac", "phone", "edge", "mac", "phone", "edge", "mac"}
	for i, w := range want {
		dev, err := c.pickDevice("")
		if err != nil || dev.Tag != w {
			t.Fatalf("call %d: got %v %v, want %s", i, dev, err, w)
		}
	}
}

func TestCTProxyLineAndSession(t *testing.T) {
	u, err := ctProxyURL("abc-sess-old12345-life-180:pw:gate.example.com:8080")
	if err != nil || u != "http://abc-sess-old12345-life-180:pw@gate.example.com:8080" {
		t.Fatalf("bare line: %q %v", u, err)
	}
	if got := ctProxySession(u, "new00001"); got != "http://abc-sess-new00001-life-180:pw@gate.example.com:8080" {
		t.Fatalf("session: %q", got)
	}
	if got := ctProxySession("http://u-session-7:pw@h:1", "x9"); got != "http://u-session-x9:pw@h:1" {
		t.Fatalf("session- form: %q", got)
	}
	if got := ctProxySession("http://plain:pw@h:1", "x9"); got != "http://plain:pw@h:1" {
		t.Fatalf("no field must stay: %q", got)
	}
	if _, err := ctProxyURL("a:b:c"); err == nil {
		t.Fatal("three parts must be refused")
	}
	if a, b := ctNewSession(), ctNewSession(); a == b || len(a) != 8 {
		t.Fatalf("sessions %q %q", a, b)
	}
}

func TestCTRatePaces(t *testing.T) {
	r := newCTRate(600) // 600/min => 100ms spacing
	if r.interval != 100*time.Millisecond {
		t.Fatalf("interval %v", r.interval)
	}
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 4; i++ { // first is immediate, then +100ms each
		if err := r.wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 280*time.Millisecond || d > 600*time.Millisecond {
		t.Fatalf("4 slots took %v, want ~300ms", d)
	}
}

func TestCTRateHonoursContext(t *testing.T) {
	r := newCTRate(6) // 10s spacing
	_ = r.wait(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := r.wait(ctx); err == nil {
		t.Fatal("second slot should block and hit the deadline")
	}
}

func TestCDEndpoint(t *testing.T) {
	s := &server{}
	call := func(body string) (int, map[string]string) {
		r := httptest.NewRequest(http.MethodPost, "/cd", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.cd(w, r)
		out := map[string]string{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := call(`{"ct":"0abc","st":"1795243012667","h":"h1","fc":"","version":"j-1.2.1001","host":"www.example.com"}`)
	if code != 200 {
		t.Fatalf("status %d %v", code, out)
	}
	for _, k := range []string{"x-kpsdk-ct", "x-kpsdk-cd", "x-kpsdk-v", "x-kpsdk-h"} {
		if out[k] == "" {
			t.Fatalf("missing %s in %v", k, out)
		}
	}
	if out["x-kpsdk-ct"] != "0abc" || out["x-kpsdk-h"] != "h1" || out["x-kpsdk-v"] != "j-1.2.1001" {
		t.Fatalf("echoed values wrong: %v", out)
	}
	if code, _ = call(`{"ct":"0abc"}`); code != 400 {
		t.Fatalf("missing st must be 400, got %d", code)
	}
}

// The rebuilt page must equal a page twitch really served, byte for byte.
func TestFlatRebuildsTwitchPage(t *testing.T) {
	for _, dir := range []string{"dev0", "dev1", "dev2"} {
		want, err := os.ReadFile("../config/perf-specs/" + dir + "/vm-child-fp.body")
		if err != nil {
			t.Skip(err)
		}
		m := regexp.MustCompile(`src="([^"]*ips\.js[^"]*)"`).FindSubmatch(want)
		if m == nil {
			t.Fatalf("%s: no ips.js src", dir)
		}
		req := solveRequest{IPSURL: "https://k.twitchcdn.net" + strings.ReplaceAll(string(m[1]), "&amp;", "&"), IPSBody: "x", TZ: "Asia/Calcutta"}
		if err := req.fillFlat(false); err != nil {
			t.Fatal(err)
		}
		if req.FPBody != string(want) {
			t.Fatalf("%s: rebuilt page differs\n got %q\nwant %q", dir, req.FPBody, want)
		}
		if !strings.HasPrefix(req.FPURL, "https://k.twitchcdn.net/") || !strings.Contains(req.FPURL, "/fp?x-kpsdk-v=j-") || req.PageURL != "https://www.twitch.tv/" {
			t.Fatalf("%s: urls %q %q", dir, req.FPURL, req.PageURL)
		}
	}
	bad := solveRequest{IPSURL: "https://other.example.com/a/ips.js?KP_UIDz=a&x-kpsdk-v=j-1&x-kpsdk-im=b", IPSBody: "x", TZ: "UTC"}
	if err := bad.fillFlat(false); err == nil {
		t.Fatal("unknown host must be refused")
	}
}

// A catmouse client sends ipsBody + ipsUrl + ctToken + tz, flat or in the
// kasadaRequest envelope (ips base64). Both must become the same solve.
func TestCatmouseShapesBecomeOneSolve(t *testing.T) {
	devices := []device{{Tag: "mac", UserAgent: "Mozilla/5.0 (Macintosh) Chrome/157"},
		{Tag: "phone", UserAgent: "Mozilla/5.0 (Linux; Android 10; K) Chrome/156 Mobile", Mobile: true},
		{Tag: "edge", UserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/157 Edg/157"}}
	flat := cmSolveRequest{}
	_ = json.Unmarshal([]byte(`{"ipsBody":"BODY","ipsUrl":"https://h/a/ips.js?x=1","ctToken":"CT","kpsdkV":"j-1.2.1001","tz":"Asia/Kolkata","tzOffset":-330}`), &flat)
	env := cmSolveRequest{}
	_ = json.Unmarshal([]byte(`{"mode":0,"kasadaRequest":{"site":"h","version":"j-1.2.1001","ips":"Qk9EWQ==","ipsUrl":"https://h/a/ips.js?x=1","ctHeader":"CT","userAgent":"Mozilla/5.0 (Linux; Android 14) Chrome/150 Mobile","Timezone":"Asia/Kolkata","TimezoneOffset":-330}}`), &env)
	a, err := flat.toSolve(devices)
	if err != nil {
		t.Fatal(err)
	}
	b, err := env.toSolve(devices)
	if err != nil {
		t.Fatal(err)
	}
	if a.IPSBody != "BODY" || a.IPSURL != "https://h/a/ips.js?x=1" || a.TZ != "Asia/Kolkata" || a.Device != "mac" {
		t.Fatalf("flat: %+v", a)
	}
	if b.IPSBody != a.IPSBody || b.IPSURL != a.IPSURL || b.TZ != a.TZ || b.Device != "phone" {
		t.Fatalf("envelope: %+v", b)
	}
	if got := deviceForUA(devices, "Mozilla/5.0 (Windows NT 10.0) Chrome/150 Edg/150"); got != "edge" {
		t.Fatalf("Edge user agent picked %q", got)
	}
	noGeo := cmSolveRequest{IPSBody: "x", IPSURL: "https://h/a/ips.js"}
	if _, err = noGeo.toSolve(devices); err == nil || !strings.Contains(err.Error(), "missing geo") {
		t.Fatalf("no tz must be refused as missing geo, got %v", err)
	}
}

// POST /Solver/cd with h and version sent needs no site: host, platform, ct
// are enough beside them, and st defaults to now.
func TestCatmouseCD(t *testing.T) {
	s := &server{}
	call := func(body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		s.cmCD(w, httptest.NewRequest(http.MethodPost, "/Solver/cd", strings.NewReader(body)))
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := call(`{"host":"www.example.com","platform":"web","ct":"0abcdefghijklmnopq","h":"h1","version":"j-1.2.1001"}`)
	four, _ := out["headers"].(map[string]any)
	if code != 200 || out["success"] != true || out["cd"] == "" || out["cd"] != four["x-kpsdk-cd"] || four["x-kpsdk-h"] != "h1" {
		t.Fatalf("status %d %v", code, out)
	}
	var cd struct{ ST, RST float64 }
	if err := json.Unmarshal([]byte(out["cd"].(string)), &cd); err != nil || cd.ST == 0 || cd.ST != cd.RST {
		t.Fatalf("st must default to now (st == rst): %v %+v", err, cd)
	}
	if code, out = call(`{"host":"www.example.com","platform":"web","ct":"0abcdefghijklmnopq"}`); code != 400 || out["success"] != false {
		t.Fatalf("no site access and no h must be 400, got %d %v", code, out)
	}
	if code, _ = call(`{"host":"www.example.com","platform":"android","ct":"0abcdefghijklmnopq","h":"h1","version":"j-1"}`); code != 422 {
		t.Fatalf("android must be 422, got %d", code)
	}
	if code, _ = call(`{"host":"www.example.com","ct":"short","h":"h1","version":"j-1"}`); code != 400 {
		t.Fatalf("short ct must be 400, got %d", code)
	}
}

// A caller may bring its own proxy on /ct and /token, by query or JSON body.
func TestCTCallInputsReadsCallerProxy(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/token?device=phone&proxy=u:p:1.2.3.4:8000", nil)
	call, err := ctCallInputs(r)
	dev, proxy := call.device, call.proxy
	if err != nil || dev != "phone" || proxy != "http://u:p@1.2.3.4:8000" {
		t.Fatalf("query: %q %q %v", dev, proxy, err)
	}
	r = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(`{"device":"edge","proxy":"http://a:b@h.example:9"}`))
	if call, err = ctCallInputs(r); err != nil || call.device != "edge" || call.proxy != "http://a:b@h.example:9" {
		t.Fatalf("body: %+v %v", call, err)
	}
	r = httptest.NewRequest(http.MethodGet, "/token", nil)
	if call, err = ctCallInputs(r); err != nil || call.device != "" || call.proxy != "" {
		t.Fatalf("empty: %+v %v", call, err)
	}
	r = httptest.NewRequest(http.MethodGet, "/token?proxy=a:b:c", nil)
	if _, err = ctCallInputs(r); err == nil {
		t.Fatal("a bad proxy line must be refused")
	}
}

func TestProxyMissingOnlyInTheExe(t *testing.T) {
	for _, c := range []struct {
		slim        bool
		call, fixed string
		want        bool
	}{
		{true, "", "", true},
		{true, "http://h:1", "", false},
		{true, "", "http://h:1", false},
		{false, "", "", false},
	} {
		if got := proxyMissing(c.slim, c.call, c.fixed); got != c.want {
			t.Errorf("proxyMissing(%v, %q, %q) = %v, want %v", c.slim, c.call, c.fixed, got, c.want)
		}
	}
}

// The exe has no site of its own: the caller names it by its /fp URL (or the
// /tl URL), and everything else follows from that.
func TestCTSiteFromCall(t *testing.T) {
	ks, err := ctSiteFromCall("", "https://k.twitchcdn.net/aa/bb/fp?x-kpsdk-v=j-1.2.1001")
	if err != nil {
		t.Fatal(err)
	}
	want := ctSite{PageURL: "https://www.twitch.tv/", FPHost: "k.twitchcdn.net",
		PJSURL: "https://k.twitchcdn.net/aa/bb/p.js", Base: "https://k.twitchcdn.net/aa/bb", HState: "01"}
	if ks != want {
		t.Fatalf("twitch fp: %+v", ks)
	}
	ks, err = ctSiteFromCall("https://shop.example/login?x=1", "https://shop.example/aa/bb/tl")
	if err != nil || ks.PageURL != "https://shop.example/login?x=1" || ks.Base != "https://shop.example/aa/bb" {
		t.Fatalf("tl url + page: %+v %v", ks, err)
	}
	if ks, err = ctSiteFromCall("", "https://shop.example/aa/bb/fp"); err != nil || ks.PageURL != "https://shop.example/" {
		t.Fatalf("same-origin default page: %+v %v", ks, err)
	}
	for _, bad := range []string{"not a url", "https://shop.example/fp", "ftp://shop.example/aa/bb/fp", "https://shop.example/aa/bb/"} {
		if _, err = ctSiteFromCall("", bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if _, err = ctSiteFromCall("::bad", "https://shop.example/aa/bb/fp"); err == nil {
		t.Error("a bad pageUrl must be refused")
	}
}

func TestCallSiteNeedsFPURLWithoutADefault(t *testing.T) {
	c := &ctServer{}
	if _, err := c.callSite("", ""); err == nil || !strings.Contains(err.Error(), "fpUrl") {
		t.Fatalf("no default, no fpUrl: want an error naming fpUrl, got %v", err)
	}
	ks, err := c.callSite("", "https://shop.example/aa/bb/fp")
	if err != nil || ks.FPHost != "shop.example" {
		t.Fatalf("no default, fpUrl: %+v %v", ks, err)
	}
	c = &ctServer{hasSite: true, site: ctSite{FPHost: "sso.example", Base: "https://sso.example/a/b"}}
	if ks, err = c.callSite("", ""); err != nil || ks.FPHost != "sso.example" {
		t.Fatalf("default: %+v %v", ks, err)
	}
	if ks, err = c.callSite("", "https://shop.example/aa/bb/fp"); err != nil || ks.FPHost != "shop.example" {
		t.Fatalf("a call's fpUrl wins over the default: %+v %v", ks, err)
	}
}

func TestCTCallInputsReadsTheSite(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/token?fpUrl=https%3A%2F%2Fs.example%2Fa%2Fb%2Ffp&pageUrl=https%3A%2F%2Fs.example%2Flogin", nil)
	call, err := ctCallInputs(r)
	if err != nil || call.fpURL != "https://s.example/a/b/fp" || call.pageURL != "https://s.example/login" {
		t.Fatalf("query: %+v %v", call, err)
	}
	r = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(`{"fpUrl":"https://s.example/a/b/fp","pageUrl":"https://s.example/x"}`))
	if call, err = ctCallInputs(r); err != nil || call.fpURL != "https://s.example/a/b/fp" || call.pageURL != "https://s.example/x" {
		t.Fatalf("body: %+v %v", call, err)
	}
}

// Two sites through one exe must not share a build or an /mfc answer.
func TestSiteCachesAreKeptPerSite(t *testing.T) {
	c := &ctServer{}
	a := ctSite{Base: "https://a.example/x/y"}
	b := ctSite{Base: "https://b.example/x/y"}
	c.putVersion(a, "j-1")
	if v, ok := c.getVersion(a); !ok || v != "j-1" {
		t.Fatalf("a: %q %v", v, ok)
	}
	if v, ok := c.getVersion(b); ok {
		t.Fatalf("b must miss, got %q", v)
	}
	if mfcKey(a, "ua", "j-1") == mfcKey(b, "ua", "j-1") {
		t.Fatal("mfc key must carry the site")
	}
}
