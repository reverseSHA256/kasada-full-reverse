package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Every test and every Node/goja/Frida oracle in this package runs on the
// static session (remaining.md §11.86 Task 5). A child process a test starts
// inherits it too.
func TestMain(m *testing.M) {
	os.Setenv("LIVE_FP_STATIC", "1")
	os.Unsetenv("LIVE_FP_SEED")
	liveApplySession(staticLiveSession())
	os.Exit(m.Run())
}

func TestLiveSessionDeterministic(t *testing.T) {
	for _, seed := range []uint64{0, 1, 42, math.MaxUint64} {
		a, b := newLiveSession(seed), newLiveSession(seed)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("seed %d drew two different sessions", seed)
		}
		ja, _ := json.Marshal(a)
		var back liveSession
		if err := json.Unmarshal(ja, &back); err != nil || !reflect.DeepEqual(a, back) {
			t.Fatalf("seed %d session does not survive JSON: %v", seed, err)
		}
	}
	if reflect.DeepEqual(newLiveSession(1), newLiveSession(2)) {
		t.Fatal("seeds 1 and 2 drew the same session")
	}
}

func TestLiveSessionStaticEqualsMeasured(t *testing.T) {
	s := staticLiveSession()
	if err := liveSessionCoherent(s); err != nil {
		t.Fatalf("static session incoherent: %v", err)
	}
	want := []struct {
		name      string
		got, want float64
	}{
		{"width", s.ScreenWidth, 2560}, {"height", s.ScreenHeight, 1440},
		{"availWidth", s.AvailWidth, 2560}, {"availHeight", s.AvailHeight, 1318},
		{"availLeft", s.AvailLeft, 0}, {"availTop", s.AvailTop, 30}, {"colorDepth", s.ColorDepth, 30},
		{"outerWidth", s.OuterWidth, 1200}, {"outerHeight", s.OuterHeight, 1274},
		{"rtt", s.RTT, 100}, {"downlink", s.Downlink, 10},
		{"level", s.BatteryLevel, 1}, {"chargingTime", s.BatteryChargingTime, 0},
		{"quota", s.Quota, 10737418240},
		{"heapLimit", s.device().JSHeapSizeLimit, 4395630592},
		{"heapTotal", s.HeapTotal, 44947549}, {"heapUsed", s.HeapUsed, 31429233},
	}
	for _, w := range want {
		if w.got != w.want {
			t.Errorf("static %s = %v, want %v", w.name, w.got, w.want)
		}
	}
	if !s.BatteryCharging || !math.IsInf(liveBatteryTime(s.BatteryDischargingTime), 1) {
		t.Error("static battery must be charging with dischargingTime Infinity")
	}
	if s.RTC.Ufrag != "0000" || s.RTC.SessionID != "1000000000000000000" {
		t.Errorf("static rtc changed: %+v", s.RTC)
	}
}

func TestLiveSessionCoherence1000(t *testing.T) {
	widths, depths, outers, rtts := map[float64]bool{}, map[float64]bool{}, map[float64]bool{}, map[float64]bool{}
	for seed := uint64(0); seed < 1000; seed++ {
		s := newLiveSession(seed)
		if err := liveSessionCoherent(s); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if s.Static || s.Seed != seed {
			t.Fatalf("seed %d: session marked static=%v seed=%d", seed, s.Static, s.Seed)
		}
		widths[s.ScreenWidth], depths[s.ColorDepth], outers[s.OuterWidth], rtts[s.RTT] = true, true, true, true
	}
	if len(widths) < 4 || len(depths) != 2 || len(outers) < 100 || len(rtts) < 4 {
		t.Fatalf("no spread: widths %d depths %d outers %d rtts %d", len(widths), len(depths), len(outers), len(rtts))
	}
}

// Review focus: a window bigger than the screen and a 30-bit depth on an
// SDR-only panel must both be rejected, so the draw loop redraws them.
func TestLiveSessionCoherenceRejects(t *testing.T) {
	base := newLiveSession(7)
	bad := map[string]func(*liveSession){
		"window wider than avail":   func(s *liveSession) { s.OuterWidth = s.AvailWidth + 1 },
		"window taller than screen": func(s *liveSession) { s.OuterHeight = s.ScreenHeight + 1 },
		"avail outside screen":      func(s *liveSession) { s.AvailWidth = s.ScreenWidth + 10 },
		"30-bit on SDR panel": func(s *liveSession) {
			s.ScreenWidth, s.ScreenHeight, s.ColorDepth = 1920, 1080, 30
			s.AvailWidth, s.AvailHeight, s.AvailLeft = 1920, 1000, 0
			s.OuterWidth, s.OuterHeight = 1200, 900
		},
		"unlisted monitor":  func(s *liveSession) { s.ScreenWidth = 1234 },
		"rtt not 50 step":   func(s *liveSession) { s.RTT = 120 },
		"downlink over cap": func(s *liveSession) { s.Downlink = 10.05 },
		"heap used > total": func(s *liveSession) { s.HeapUsed = s.HeapTotal + 1 },
	}
	for name, mutate := range bad {
		s := base
		mutate(&s)
		if liveSessionCoherent(s) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLiveNetworkQuantization(t *testing.T) {
	for _, c := range []struct{ in, want float64 }{{24, 0}, {25, 50}, {74, 50}, {75, 100}, {9999, 3000}} {
		if got := liveQuantizeRTT(c.in); got != c.want {
			t.Errorf("rtt %v -> %v, want %v", c.in, got, c.want)
		}
	}
	for _, c := range []struct{ in, want float64 }{{1524, 1.5}, {1525, 1.55}, {9_974, 9.95}, {12_000, 10}} {
		if got := liveQuantizeDownlink(c.in); got != c.want {
			t.Errorf("downlink %v kbps -> %v, want %v", c.in, got, c.want)
		}
	}
}

func TestLiveSessionChoice(t *testing.T) {
	t.Setenv("LIVE_FP_STATIC", "1")
	if _, fresh, err := liveSessionChoice(); err != nil || fresh {
		t.Fatalf("LIVE_FP_STATIC=1: fresh=%v err=%v", fresh, err)
	}
	t.Setenv("LIVE_FP_STATIC", "")
	t.Setenv("LIVE_FP_SEED", "12345")
	if seed, fresh, err := liveSessionChoice(); err != nil || !fresh || seed != 12345 {
		t.Fatalf("LIVE_FP_SEED: seed=%d fresh=%v err=%v", seed, fresh, err)
	}
	t.Setenv("LIVE_FP_SEED", "nope")
	if _, _, err := liveSessionChoice(); err == nil {
		t.Fatal("a bad LIVE_FP_SEED must fail, not fall back to random")
	}
	t.Setenv("LIVE_FP_SEED", "")
	a, fa, _ := liveSessionChoice()
	b, fb, _ := liveSessionChoice()
	if !fa || !fb || a == b {
		t.Fatalf("default must be a fresh random seed: %d/%v %d/%v", a, fa, b, fb)
	}
}

// Task 3: the seed crosses into the VM child through the spec, and a spec
// without the fields (written before sessions) is static.
func TestVMChildSpecCarriesSession(t *testing.T) {
	raw, err := json.Marshal(kasadaVMChildSpec{Source: "x", FPFresh: true, FPSeed: math.MaxUint64 - 3})
	if err != nil {
		t.Fatal(err)
	}
	var back kasadaVMChildSpec
	if err = json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.FPFresh || back.FPSeed != math.MaxUint64-3 {
		t.Fatalf("spec lost the session: %+v", back)
	}
	var old kasadaVMChildSpec
	if err = json.Unmarshal([]byte(`{"Source":"x"}`), &old); err != nil || old.FPFresh {
		t.Fatalf("old spec must decode static: %+v %v", old, err)
	}
	dir := t.TempDir()
	defer liveApplySession(staticLiveSession())
	if err = liveInstallSessionFromSpec(back, dir); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "fp-session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got liveSession
	if err = json.Unmarshal(saved, &got); err != nil || !reflect.DeepEqual(got, newLiveSession(back.FPSeed)) {
		t.Fatalf("fp-session.json is not the seed's session: %v", err)
	}
	if !reflect.DeepEqual(liveCurrentSession, got) {
		t.Fatal("child did not install the spec's session")
	}
}

// Task 4: with the static session every fixture carries the old literals.
func TestFixturesUseStaticSessionByDefaultInTests(t *testing.T) {
	if !liveCurrentSession.Static {
		t.Fatal("tests must run on the static session")
	}
	screen := bootstrapBrowserFixture["screen"]
	for k, v := range map[string]float64{"width": 2560, "height": 1440, "availWidth": 2560, "availHeight": 1318,
		"availLeft": 0, "availTop": 30, "colorDepth": 30, "pixelDepth": 30} {
		if screen[k] != v {
			t.Errorf("screen.%s = %v, want %v", k, screen[k], v)
		}
	}
	if bootstrapWindowGetters["outerWidth"] != 1200 || bootstrapWindowGetters["outerHeight"] != 1274 {
		t.Errorf("outer = %vx%v", bootstrapWindowGetters["outerWidth"], bootstrapWindowGetters["outerHeight"])
	}
	if bootstrapBrowserFixture["navigator"]["hardwareConcurrency"] != 15.0 {
		t.Error("hardwareConcurrency changed")
	}
	nav := map[string]any{}
	for _, kv := range domNavigatorExtra {
		nav[kv.K] = kv.V
	}
	if nav["deviceMemory"] != 16.0 {
		t.Errorf("deviceMemory = %v", nav["deviceMemory"])
	}
	conn := nav["connection"].(domObj)
	if conn[1].V != 100.0 || conn[2].V != 10.0 {
		t.Errorf("connection = %v", conn)
	}
	sdp := liveRTCOfferSDP()
	if !strings.Contains(sdp, "a=ice-ufrag:0000\r\n") || !strings.Contains(sdp, "o=- 1000000000000000000 2 ") {
		t.Error("static SDP changed")
	}
}

// Applying a drawn session moves every table, and applying static restores
// the literals exactly.
func TestLiveApplySessionMovesFixtures(t *testing.T) {
	defer liveApplySession(staticLiveSession())
	var s liveSession
	for seed := uint64(0); ; seed++ {
		if s = newLiveSession(seed); s.ScreenWidth != 2560 && s.RTT != 100 && !s.BatteryCharging {
			break
		}
	}
	liveApplySession(s)
	screen := bootstrapBrowserFixture["screen"]
	if screen["width"] != s.ScreenWidth || screen["availHeight"] != s.AvailHeight || screen["pixelDepth"] != s.ColorDepth {
		t.Fatalf("screen not applied: %v", screen)
	}
	if bootstrapWindowGetters["outerWidth"] != s.OuterWidth {
		t.Fatal("window not applied")
	}
	for _, kv := range domNavigatorExtra {
		switch kv.K {
		case "connection":
			if kv.V.(domObj)[1].V != s.RTT {
				t.Fatal("rtt not applied")
			}
		case "getBattery":
			b := kv.V.(domFn).Value.(domObj)
			if b[0].V != false || b[3].V != s.BatteryLevel || math.IsInf(b[2].V.(float64), 1) {
				t.Fatalf("battery not applied: %v", b)
			}
		}
	}
	if !strings.Contains(bootstrapWindowFixtureJS(), fmt.Sprintf("return %v}", s.OuterWidth)) {
		t.Fatal("JS oracle twin does not carry the drawn window")
	}
	liveApplySession(staticLiveSession())
	if bootstrapBrowserFixture["screen"]["width"] != 2560.0 || bootstrapWindowGetters["outerWidth"] != 1200.0 {
		t.Fatal("static did not restore")
	}
}

var (
	sdpUfrag = regexp.MustCompile(`(?m)^a=ice-ufrag:([A-Za-z0-9+/]+)\r$`)
	sdpPwd   = regexp.MustCompile(`(?m)^a=ice-pwd:([A-Za-z0-9+/]+)\r$`)
	sdpFP    = regexp.MustCompile(`(?m)^a=fingerprint:sha-256 ((?:[0-9A-F]{2}:){31}[0-9A-F]{2})\r$`)
	sdpO     = regexp.MustCompile(`(?m)^o=- ([0-9]+) 2 IN IP4 127\.0\.0\.1\r$`)
	sdpExt   = regexp.MustCompile(`(?m)^a=extmap:\d+ [^\r\n]+`)
	mdnsName = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.local$`)
)

func TestWebRTCSDPDrawnValid(t *testing.T) {
	staticExt := sdpExt.FindAllString(liveRTCOfferSDP(), -1)
	defer liveApplySession(staticLiveSession())
	seen := map[string]bool{}
	for seed := uint64(1); seed <= 20; seed++ {
		liveApplySession(newLiveSession(seed))
		sdp := liveRTCOfferSDP()
		if strings.Count(sdp, "\r\nm=") != 3 {
			t.Fatalf("seed %d: want 3 m-lines", seed)
		}
		u, p, f, o := sdpUfrag.FindAllStringSubmatch(sdp, -1), sdpPwd.FindAllStringSubmatch(sdp, -1),
			sdpFP.FindAllStringSubmatch(sdp, -1), sdpO.FindStringSubmatch(sdp)
		if len(u) != 3 || len(p) != 3 || len(f) != 3 || o == nil {
			t.Fatalf("seed %d: ufrag %d pwd %d fp %d o %v", seed, len(u), len(p), len(f), o)
		}
		if len(u[0][1]) != 4 || len(p[0][1]) != 24 || u[1][1] != u[0][1] || p[2][1] != p[0][1] || f[1][1] != f[0][1] {
			t.Fatalf("seed %d: bad ice values %q %q", seed, u[0][1], p[0][1])
		}
		if !reflect.DeepEqual(sdpExt.FindAllString(sdp, -1), staticExt) {
			t.Fatalf("seed %d: extmap order changed", seed)
		}
		seen[u[0][1]+p[0][1]+f[0][1]+o[1]] = true
	}
	if len(seen) != 20 {
		t.Fatalf("only %d distinct SDP session values over 20 seeds", len(seen))
	}
}

func TestWebRTCCandidatesDrawnMDNS(t *testing.T) {
	defer liveApplySession(staticLiveSession())
	s := newLiveSession(99)
	liveApplySession(s)
	cands := liveRTCHostCandidateData()
	if len(cands) != 6 {
		t.Fatalf("%d candidates, want 6", len(cands))
	}
	names, ports := map[string]bool{}, map[float64]bool{}
	for i, c := range cands {
		addr := c["address"].(string)
		if !mdnsName.MatchString(addr) {
			t.Fatalf("candidate %d address %q is not a v4 mDNS name", i, addr)
		}
		names[addr] = true
		port := c["port"].(float64)
		if port < 49152 || port > 65535 {
			t.Fatalf("port %v not ephemeral", port)
		}
		ports[port] = true
		if c["usernameFragment"] != s.RTC.Ufrag || !strings.Contains(c["candidate"].(string), " ufrag "+s.RTC.Ufrag+" ") {
			t.Fatalf("candidate %d ufrag mismatch", i)
		}
		if c["sdpMLineIndex"] != float64(i/2) {
			t.Fatalf("candidate %d on m-line %v", i, c["sdpMLineIndex"])
		}
	}
	if len(names) != 2 || len(ports) != 6 {
		t.Fatalf("names %d ports %d, want 2 and 6", len(names), len(ports))
	}
	if s.RTC.Ifaces[0].Foundation == s.RTC.Ifaces[1].Foundation {
		t.Fatal("two interfaces share a foundation")
	}
}
