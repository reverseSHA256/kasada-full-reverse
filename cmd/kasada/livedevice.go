package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"
)

// liveDevice is one Mac CHIP FAMILY whose fingerprint was measured in real
// Chrome (remaining.md §11.85). Everything that is fixed by the hardware lives
// here: core count, deviceMemory, the V8 heap limit, the GPU identity that the
// GL / canvas / audio / font / voice tables were captured on, and the colour
// depths its displays report.
//
// The large measured tables (livegldata.go, livecanvaspixelsdata.go,
// liveaudiofixture.go, livefontface.go, livespeechdata.go) stay where they are
// and belong to the device named by GLUnmaskedRenderer. A second family needs
// its own real Chrome NetLog capture on that chip (no CDP); when one exists,
// its tables get keyed by device the same way.
//
// What varies BETWEEN USERS of one device (screen, window, network, battery,
// heap in use, WebRTC session values) is drawn per session, see liveSession.
type liveDevice struct {
	Name               string
	Cores              float64
	DeviceMemory       float64
	JSHeapSizeLimit    float64
	GLUnmaskedVendor   string
	GLUnmaskedRenderer string
	// ColorDepths a display attached to this Mac can report, ascending.
	ColorDepths []float64
	// Mobile is set for a phone (livemobile.go); nil is a desktop.
	Mobile *liveMobile

	// What the browser on this device says about itself on the wire. One
	// place per device; liveuseragent.go holds the literals.
	Tag            string // short name on serve lines and LIVE_FP_POOL: mac, phone, edge
	UA             string
	UAMajor        int
	AcceptLanguage string
	// Hints returns the sec-ch-ua headers; nil means the desktop Chrome form
	// built from ua_version (kasadaClientHints).
	Hints func() map[string]string
	// NavAccept is the Accept of a document/iframe navigation, "" for the
	// Mac Chrome one (liveChromeNavigationAccept).
	NavAccept string
	// InMix: the pool draw may pick this device. Set only after a
	// device-only live solve has passed (CLAUDE.md §8.6).
	InMix bool
	// Static is the measured session (row-diff reference), Draw a drawn one,
	// Coherent its sanity check, Apply writes the device over the fixture
	// tables. All nil on the Mac, whose values are the fixture defaults.
	Static   func(d int) liveSession
	Draw     func(rng *mrand.Rand, seed uint64, d int) liveSession
	Coherent func(s liveSession) error
	Apply    func(s liveSession)
}

// liveDevicePool is every measured device. One entry today: this Mac.
var liveDevicePool = []liveDevice{
	{
		Name: "Apple M5 Pro",
		// MEASURED in real Chrome 155 on this machine (livebrowserfixture.go,
		// livenavfixture.go, liveprotoreshape.go).
		Cores:              15,
		DeviceMemory:       16,
		JSHeapSizeLimit:    4395630592,
		GLUnmaskedVendor:   liveGLUnmaskedVendor,
		GLUnmaskedRenderer: liveGLUnmaskedRenderer,
		// 30 is the measured HDR display; 24 is an SDR monitor on the same Mac.
		ColorDepths: []float64{24, 30},
		Tag:         "mac", UA: liveChromeUA, UAMajor: liveChromeMajorVersion,
		// In the draw. It was out for a few hours on 2026-11-17 while build
		// j-1.2.992 rejected it on sso; back after 8/8 passes on the Chrome
		// 157 profile with the matching sec-ch-ua (remaining.md §11.111).
		AcceptLanguage: liveChromeAcceptLanguage, InMix: true,
		Apply: liveApplyMac,
	},
}

// liveDeviceForSession picks the pool member a seed's session runs on.
func liveDeviceForSession(seed uint64) liveDevice {
	return liveDevicePool[liveDeviceIndex(seed)]
}

func liveDeviceIndex(seed uint64) int {
	// The device is named by the solve's config (its user agent) and reaches
	// the session through liveSessionOn; a bare seed means the Mac unless
	// LIVE_FP_DEVICE forces another. The pool mix is drawn in liveMixConfig.
	if d, ok := liveForcedDevice(); ok {
		return d
	}
	return 0
}

// liveMonitor is a display a DPR-1 Mac desktop can drive. DPR stays 1 because
// the measured canvas pixels are DPR 1; a Retina panel would change them.
type liveMonitor struct {
	Width, Height float64
	// ColorDepths the panel reports: SDR panels 24, HDR-capable ones 24 or 30.
	ColorDepths []float64
}

// liveMonitors are common external panels at their native size. The first
// entry is the measured one (2560x1440, 30-bit).
var liveMonitors = []liveMonitor{
	{2560, 1440, []float64{24, 30}},
	{1920, 1080, []float64{24}},
	{1920, 1200, []float64{24}},
	{2560, 1080, []float64{24}},
	{3440, 1440, []float64{24, 30}},
	{3840, 1600, []float64{24, 30}},
	{3840, 2160, []float64{24, 30}},
}

// liveMenuBarHeight is MEASURED on this Mac: availTop 30.
const liveMenuBarHeight = 30

// liveRTCIface is one local interface's ICE host candidate set.
type liveRTCIface struct {
	Foundation string
	Priority   float64
	Address    string
	// Ports per m-line (sdpMid 0, 1, 2).
	Ports [3]float64
}

// liveRTCSession is what one RTCPeerConnection draws for itself.
type liveRTCSession struct {
	Ufrag, Pwd, SessionID, Fingerprint string
	Ifaces                             [2]liveRTCIface
}

// liveSession is the soft half of a fingerprint: what differs between two
// users of the same liveDevice, drawn fresh per solve. Battery times use -1
// for Infinity so the session stays JSON.
type liveSession struct {
	Seed   uint64 `json:"seed"`
	Static bool   `json:"static"`
	Device int    `json:"device"`

	ScreenWidth  float64 `json:"screen_width"`
	ScreenHeight float64 `json:"screen_height"`
	AvailWidth   float64 `json:"avail_width"`
	AvailHeight  float64 `json:"avail_height"`
	AvailLeft    float64 `json:"avail_left"`
	AvailTop     float64 `json:"avail_top"`
	ColorDepth   float64 `json:"color_depth"`
	OuterWidth   float64 `json:"outer_width"`
	OuterHeight  float64 `json:"outer_height"`

	RTT      float64 `json:"rtt"`
	Downlink float64 `json:"downlink"`

	BatteryCharging        bool    `json:"battery_charging"`
	BatteryLevel           float64 `json:"battery_level"`
	BatteryChargingTime    float64 `json:"battery_charging_time"`
	BatteryDischargingTime float64 `json:"battery_discharging_time"`

	Quota     float64 `json:"quota"`
	HeapTotal float64 `json:"heap_total"`
	HeapUsed  float64 `json:"heap_used"`

	RTC liveRTCSession `json:"rtc"`
}

func (s liveSession) device() liveDevice { return liveDevicePool[s.Device] }

// liveBatteryTime turns the JSON-safe -1 back into Chrome's Infinity.
func liveBatteryTime(v float64) float64 {
	if v < 0 {
		return math.Inf(1)
	}
	return v
}

// staticLiveSession is today's measured M5 Pro values byte for byte. Tests,
// oracles and row-diff tools run on it.
func staticLiveSession() liveSession {
	return liveSession{
		Static: true,
		// remaining.md §11.85 "Now": measured 2026-10-21/25 on this Mac.
		ScreenWidth: 2560, ScreenHeight: 1440, AvailWidth: 2560, AvailHeight: 1318,
		AvailLeft: 0, AvailTop: 30, ColorDepth: 30,
		OuterWidth: 1200, OuterHeight: 1274,
		RTT: 100, Downlink: 10,
		BatteryCharging: true, BatteryLevel: 1, BatteryChargingTime: 0, BatteryDischargingTime: -1,
		Quota: 10737418240, HeapTotal: 44947549, HeapUsed: 31429233,
		RTC: liveRTCSession{
			// Placeholders that stood in for per-connection values.
			Ufrag: "0000", Pwd: "00000000000000000000000000", SessionID: "1000000000000000000",
			Fingerprint: strings.TrimSuffix(strings.Repeat("00:", 32), ":"),
			Ifaces: [2]liveRTCIface{
				{"1734849483", 2113937151, "00000000-0000-4000-8000-000000000001.local", [3]float64{53109, 49375, 49336}},
				{"141642098", 2113939711, "00000000-0000-4000-8000-000000000002.local", [3]float64{51980, 62790, 53495}},
			},
		},
	}
}

// liveRTCPriorities are the two MEASURED interface priorities. They follow
// from candidate type and interface kind, not from the session.
var liveRTCPriorities = [2]float64{2113937151, 2113939711}

// liveICEAlphabet is rtc::CreateRandomString's alphabet (base64 characters).
const liveICEAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// newLiveSession draws one session from seed. Same seed, same session, in any
// process. A draw that fails coherence is redrawn from the same stream.
func newLiveSession(seed uint64) liveSession { return newLiveSessionOn(seed, liveDeviceIndex(seed)) }

// newLiveSessionOn draws seed's session for pool device d.
func newLiveSessionOn(seed uint64, d int) liveSession {
	rng := mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	for {
		s := liveDrawSession(rng, seed, d)
		if liveSessionCoherent(s) == nil {
			return s
		}
	}
}

func liveDrawSession(rng *mrand.Rand, seed uint64, d int) liveSession {
	if draw := liveDevicePool[d].Draw; draw != nil {
		return draw(rng, seed, d)
	}
	s := liveSession{Seed: seed, Device: d}
	between := func(lo, hi int) float64 { return float64(lo + rng.IntN(hi-lo+1)) }

	// Screen: one monitor, one of its depths. Menu bar on top; Dock on the
	// bottom, left or right, reserving its size from avail.
	mon := liveMonitors[rng.IntN(len(liveMonitors))]
	s.ScreenWidth, s.ScreenHeight = mon.Width, mon.Height
	s.ColorDepth = mon.ColorDepths[rng.IntN(len(mon.ColorDepths))]
	dock := between(48, 110)
	s.AvailTop, s.AvailLeft = liveMenuBarHeight, 0
	s.AvailWidth, s.AvailHeight = s.ScreenWidth, s.ScreenHeight-liveMenuBarHeight
	switch p := rng.IntN(100); {
	case p < 70:
		s.AvailHeight -= dock
	case p < 85:
		s.AvailLeft, s.AvailWidth = dock, s.ScreenWidth-dock
	default:
		s.AvailWidth -= dock
	}
	// Window: a third maximised to avail, the rest a free size inside it.
	if rng.IntN(3) == 0 {
		s.OuterWidth, s.OuterHeight = s.AvailWidth, s.AvailHeight
	} else {
		s.OuterWidth = between(1024, int(s.AvailWidth))
		s.OuterHeight = between(700, int(s.AvailHeight))
	}

	// NetworkInformation as Chromium reports it: rtt rounded to 50 ms (cap
	// 3000), downlink rounded to 50 kbps then in Mbps (cap 10). The per-host
	// noise salt is not applied: it is a property of the host, not the session.
	s.RTT = liveQuantizeRTT(float64(rng.IntN(240) + 25))
	if rng.IntN(2) == 0 {
		s.Downlink = 10
	} else {
		s.Downlink = liveQuantizeDownlink(float64(rng.IntN(10500) + 1500))
	}

	// Battery: half plugged in and full (also what a Mac mini reports), the
	// rest charging or on battery with an OS time estimate.
	switch p := rng.IntN(4); {
	case p < 2:
		s.BatteryCharging, s.BatteryLevel, s.BatteryChargingTime, s.BatteryDischargingTime = true, 1, 0, -1
	case p == 2:
		s.BatteryCharging, s.BatteryLevel = true, between(20, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = math.Round((1-s.BatteryLevel)*7200), -1
	default:
		s.BatteryCharging, s.BatteryLevel = false, between(15, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = -1, math.Round(s.BatteryLevel*36000)
	}

	// Quota is NOT drawn: the measured 10 GiB is an exact cap whose rule is
	// unknown, and guessing it is worse than repeating it.
	s.Quota = 10737418240
	s.HeapUsed = between(24_000_000, 42_000_000)
	s.HeapTotal = s.HeapUsed + between(6_000_000, 18_000_000)

	s.RTC = liveDrawRTC(rng)
	return s
}

func liveQuantizeRTT(ms float64) float64 {
	return math.Min(math.Round(ms/50)*50, 3000)
}

func liveQuantizeDownlink(kbps float64) float64 {
	return math.Min(math.Round(kbps/50)*50/1000, 10)
}

// liveDrawRTC draws WebRTC per-connection values the way webrtc does:
// ufrag 4 and pwd 24 chars (p2p_constants.cc ICE_UFRAG_LENGTH/ICE_PWD_LENGTH)
// from the base64 alphabet; o= session id a positive int64; DTLS sha-256
// fingerprint of a fresh certificate (uniform bytes, upper-case hex); one
// random v4 mDNS name per interface; ephemeral ports (macOS 49152-65535);
// foundations the BE32 of an HMAC under a per-process random key
// (api/candidate.cc ComputeFoundation), so a uniform uint32 per process.
func liveDrawRTC(rng *mrand.Rand) liveRTCSession {
	str := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = liveICEAlphabet[rng.IntN(len(liveICEAlphabet))]
		}
		return string(b)
	}
	fp := make([]string, 32)
	for i := range fp {
		fp[i] = fmt.Sprintf("%02X", rng.IntN(256))
	}
	r := liveRTCSession{
		Ufrag: str(4), Pwd: str(24),
		SessionID:   strconv.FormatUint(rng.Uint64()&math.MaxInt64, 10),
		Fingerprint: strings.Join(fp, ":"),
	}
	used := map[float64]bool{}
	for i := range r.Ifaces {
		var u [16]byte
		for j := range u {
			u[j] = byte(rng.IntN(256))
		}
		u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
		in := liveRTCIface{
			Foundation: strconv.FormatUint(uint64(rng.Uint32()), 10),
			Priority:   liveRTCPriorities[i],
			Address:    fmt.Sprintf("%x-%x-%x-%x-%x.local", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]),
		}
		for m := range in.Ports {
			for {
				p := float64(49152 + rng.IntN(65535-49152+1))
				if !used[p] {
					used[p], in.Ports[m] = true, p
					break
				}
			}
		}
		r.Ifaces[i] = in
	}
	return r
}

// liveSessionCoherent rejects a session no real Mac could report.
func liveSessionCoherent(s liveSession) error {
	if s.Device < 0 || s.Device >= len(liveDevicePool) {
		return fmt.Errorf("device %d not in pool", s.Device)
	}
	dev := s.device()
	if dev.Coherent != nil {
		return dev.Coherent(s)
	}
	var mon *liveMonitor
	for i := range liveMonitors {
		if liveMonitors[i].Width == s.ScreenWidth && liveMonitors[i].Height == s.ScreenHeight {
			mon = &liveMonitors[i]
		}
	}
	switch {
	case mon == nil:
		return fmt.Errorf("screen %vx%v is not a listed monitor", s.ScreenWidth, s.ScreenHeight)
	case !liveHasDepth(mon.ColorDepths, s.ColorDepth):
		return fmt.Errorf("colorDepth %v not reported by a %vx%v monitor", s.ColorDepth, s.ScreenWidth, s.ScreenHeight)
	case !liveHasDepth(dev.ColorDepths, s.ColorDepth):
		return fmt.Errorf("colorDepth %v not reported by %s", s.ColorDepth, dev.Name)
	case s.AvailTop != liveMenuBarHeight:
		return fmt.Errorf("availTop %v, menu bar is %d", s.AvailTop, liveMenuBarHeight)
	case s.AvailLeft < 0 || s.AvailLeft+s.AvailWidth > s.ScreenWidth:
		return fmt.Errorf("avail x %v+%v outside screen %v", s.AvailLeft, s.AvailWidth, s.ScreenWidth)
	case s.AvailTop+s.AvailHeight > s.ScreenHeight:
		return fmt.Errorf("avail y %v+%v outside screen %v", s.AvailTop, s.AvailHeight, s.ScreenHeight)
	case s.OuterWidth <= 0 || s.OuterHeight <= 0 || s.OuterWidth > s.AvailWidth || s.OuterHeight > s.AvailHeight:
		return fmt.Errorf("window %vx%v not inside avail %vx%v", s.OuterWidth, s.OuterHeight, s.AvailWidth, s.AvailHeight)
	case s.RTT < 0 || s.RTT > 3000 || math.Mod(s.RTT, 50) != 0:
		return fmt.Errorf("rtt %v not a 50 ms step in [0,3000]", s.RTT)
	case s.Downlink <= 0 || s.Downlink > 10 || math.Abs(s.Downlink*20-math.Round(s.Downlink*20)) > 1e-9:
		return fmt.Errorf("downlink %v not a 0.05 Mbps step in (0,10]", s.Downlink)
	case s.BatteryLevel <= 0 || s.BatteryLevel > 1:
		return fmt.Errorf("battery level %v", s.BatteryLevel)
	case s.HeapUsed <= 0 || s.HeapUsed > s.HeapTotal || s.HeapTotal > dev.JSHeapSizeLimit:
		return fmt.Errorf("heap used %v total %v limit %v", s.HeapUsed, s.HeapTotal, dev.JSHeapSizeLimit)
	}
	return nil
}

func liveHasDepth(depths []float64, d float64) bool {
	for _, v := range depths {
		if v == d {
			return true
		}
	}
	return false
}

// liveSessionChoice decides what this solve sends: LIVE_FP_STATIC=1 the
// static session, LIVE_FP_SEED=<n> a replay of seed n, LIVE_VM_DETERMINISTIC
// static, otherwise a fresh seed from crypto/rand.
func liveSessionChoice() (seed uint64, fresh bool, err error) {
	if os.Getenv("LIVE_FP_STATIC") == "1" {
		return 0, false, nil
	}
	if v := os.Getenv("LIVE_FP_SEED"); v != "" {
		seed, err = strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("LIVE_FP_SEED %q: %w", v, err)
		}
		return seed, true, nil
	}
	// A pinned run (body sha checks) pins the fingerprint too.
	if os.Getenv("LIVE_VM_DETERMINISTIC") != "" {
		return 0, false, nil
	}
	var b [8]byte
	if _, err = rand.Read(b[:]); err != nil {
		return 0, false, err
	}
	return binary.LittleEndian.Uint64(b[:]), true, nil
}

// liveSessionOn is liveSessionFor on an explicit pool device: the solve's
// config names the browser (its user agent), and the session must be that one.
func liveSessionOn(seed uint64, fresh bool, d int) liveSession {
	if d < 0 || d >= len(liveDevicePool) {
		d = 0
	}
	if !fresh {
		if static := liveDevicePool[d].Static; static != nil {
			return static(d)
		}
		return staticLiveSession()
	}
	return newLiveSessionOn(seed, d)
}

// liveDeviceForUA maps a configured user agent to its pool device.
func liveDeviceForUA(ua string) (int, bool) {
	for d := range liveDevicePool {
		if liveDevicePool[d].UA == ua {
			return d, true
		}
	}
	return 0, false
}

// liveCurrentSession is the session the fixtures install. One per process:
// a VM child applies its spec's session before building the realm.
var liveCurrentSession = staticLiveSession()

// liveApplySession installs s into the fixture tables, so the Go realm and
// the JS oracle twins (rendered from the same tables) see the same values.
func liveApplySession(s liveSession) {
	liveCurrentSession = s
	dev := s.device()
	bootstrapBrowserFixture["navigator"]["hardwareConcurrency"] = dev.Cores
	screen := bootstrapBrowserFixture["screen"]
	screen["width"], screen["height"] = s.ScreenWidth, s.ScreenHeight
	screen["availWidth"], screen["availHeight"] = s.AvailWidth, s.AvailHeight
	screen["availLeft"], screen["availTop"] = s.AvailLeft, s.AvailTop
	screen["colorDepth"], screen["pixelDepth"] = s.ColorDepth, s.ColorDepth
	bootstrapWindowGetters["outerWidth"], bootstrapWindowGetters["outerHeight"] = s.OuterWidth, s.OuterHeight
	for i, kv := range domNavigatorExtra {
		switch kv.K {
		case "deviceMemory":
			domNavigatorExtra[i].V = dev.DeviceMemory
		case "connection":
			domNavigatorExtra[i].V = domObj{{"effectiveType", "4g"}, {"rtt", s.RTT}, {"downlink", s.Downlink}, {"saveData", false}}
		case "getBattery":
			fn := kv.V.(domFn)
			fn.Value = domObj{{"charging", s.BatteryCharging}, {"chargingTime", liveBatteryTime(s.BatteryChargingTime)},
				{"dischargingTime", liveBatteryTime(s.BatteryDischargingTime)}, {"level", s.BatteryLevel}}
			domNavigatorExtra[i].V = fn
		}
	}
	if dev.Apply != nil {
		dev.Apply(s)
	}
}
