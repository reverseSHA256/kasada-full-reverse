package main

import (
	"fmt"
	"math"
	mrand "math/rand/v2"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// The Windows PC running Microsoft Edge: pool device 2. Same method as the
// phone (CLAUDE.md §8): the capture page opened by hand in Edge
// (config/devices/windows-pc/edge-capture/) and Edge's own NetLog, whose /tl body our
// VM decrypts offline (config/devices/windows-pc/edge-netlog-solve/). The decrypted
// rows are the authority.
func liveEdgeDevice() liveDevice {
	return liveDevice{
		Name:               "Windows PC (Edge)",
		Cores:              4,
		DeviceMemory:       8,
		JSHeapSizeLimit:    4395630592,
		GLUnmaskedVendor:   "Google Inc. (AMD)",
		GLUnmaskedRenderer: "ANGLE (AMD, AMD Radeon(TM) Vega 6 Graphics (0x000015DD) Direct3D11 vs_5_0 ps_5_0, D3D11)",
		ColorDepths:        []float64{24},
		Tag:                "edge", UA: liveEdgeUA, UAMajor: 158, AcceptLanguage: liveEdgeAcceptLanguage,
		Hints: liveEdgeClientHints, NavAccept: liveEdgeNavigationAccept,
		// In the mix since Edge-only live solves passed 6/6 (remaining.md §11.93).
		InMix:  true,
		Static: staticEdgeSession, Draw: liveDrawEdgeSession, Coherent: liveEdgeSessionCoherent,
		Apply: liveApplyEdge,
	}
}

// liveWindowsTaskbar is the taskbar a Windows 11 desktop reserves at the
// bottom: screen 768, avail 720.
const liveWindowsTaskbar = 48

// liveWindowsScreens are common Windows laptop panels at 100% scale. DPR
// stays 1 because the element geometry was measured at DPR 1; the first entry
// is the measured one.
var liveWindowsScreens = [][2]float64{{1366, 768}, {1920, 1080}, {1600, 900}, {1440, 900}, {1280, 720}}

// staticEdgeSession is the PC exactly as Edge's own /tl body reports it.
func staticEdgeSession(d int) liveSession {
	s := staticLiveSession()
	s.Device = d
	s.ScreenWidth, s.ScreenHeight = 1366, 768
	s.AvailWidth, s.AvailHeight, s.AvailLeft, s.AvailTop = 1366, 768-liveWindowsTaskbar, 0, 0
	s.ColorDepth = 24
	s.OuterWidth, s.OuterHeight = 1366, 720 // maximised: outer equals avail
	s.RTT, s.Downlink = 0, 10
	s.BatteryCharging, s.BatteryLevel, s.BatteryChargingTime, s.BatteryDischargingTime = false, 0.38, -1, 1724
	s.HeapTotal, s.HeapUsed = 24547691, 17916063
	return s
}

// liveDrawEdgeSession draws what differs between two users of this PC model.
func liveDrawEdgeSession(rng *mrand.Rand, seed uint64, d int) liveSession {
	s := staticEdgeSession(d)
	s.Seed, s.Static = seed, false
	between := func(lo, hi int) float64 { return float64(lo + rng.IntN(hi-lo+1)) }
	screen := liveWindowsScreens[rng.IntN(len(liveWindowsScreens))]
	s.ScreenWidth, s.ScreenHeight = screen[0], screen[1]
	s.AvailWidth, s.AvailHeight = screen[0], screen[1]-liveWindowsTaskbar
	// Two thirds maximised (what was measured), the rest a free window.
	if rng.IntN(3) != 0 {
		s.OuterWidth, s.OuterHeight = s.AvailWidth, s.AvailHeight
	} else {
		s.OuterWidth = between(1024, int(s.AvailWidth))
		s.OuterHeight = between(600, int(s.AvailHeight))
	}
	// Edge reported rtt 0 in both measurements; a share of sessions keep it.
	if rng.IntN(2) == 0 {
		s.RTT = 0
	} else {
		s.RTT = liveQuantizeRTT(float64(rng.IntN(240) + 25))
	}
	if rng.IntN(2) == 0 {
		s.Downlink = 10
	} else {
		s.Downlink = liveQuantizeDownlink(float64(rng.IntN(10500) + 1500))
	}
	switch p := rng.IntN(4); {
	case p == 0:
		s.BatteryCharging, s.BatteryLevel, s.BatteryChargingTime, s.BatteryDischargingTime = true, 1, 0, -1
	case p == 1:
		s.BatteryCharging, s.BatteryLevel = true, between(20, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = math.Round((1-s.BatteryLevel)*6000), -1
	default:
		s.BatteryCharging, s.BatteryLevel = false, between(15, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = -1, math.Round(s.BatteryLevel*9000)
	}
	s.HeapUsed = between(14_000_000, 26_000_000)
	s.HeapTotal = s.HeapUsed + between(4_000_000, 12_000_000)
	s.RTC = liveDrawRTC(rng)
	return s
}

func liveEdgeSessionCoherent(s liveSession) error {
	dev := s.device()
	listed := false
	for _, screen := range liveWindowsScreens {
		if screen[0] == s.ScreenWidth && screen[1] == s.ScreenHeight {
			listed = true
		}
	}
	switch {
	case !listed:
		return fmt.Errorf("screen %vx%v is not a listed Windows panel", s.ScreenWidth, s.ScreenHeight)
	case s.AvailTop != 0 || s.AvailLeft != 0 || s.AvailHeight != s.ScreenHeight-liveWindowsTaskbar:
		return fmt.Errorf("avail %vx%v at %v,%v does not leave a bottom taskbar", s.AvailWidth, s.AvailHeight, s.AvailLeft, s.AvailTop)
	case s.OuterWidth <= 0 || s.OuterHeight <= 0 || s.OuterWidth > s.AvailWidth || s.OuterHeight > s.AvailHeight:
		return fmt.Errorf("window %vx%v not inside avail %vx%v", s.OuterWidth, s.OuterHeight, s.AvailWidth, s.AvailHeight)
	case s.BatteryLevel <= 0 || s.BatteryLevel > 1:
		return fmt.Errorf("battery level %v", s.BatteryLevel)
	case s.HeapUsed <= 0 || s.HeapUsed > s.HeapTotal || s.HeapTotal > dev.JSHeapSizeLimit:
		return fmt.Errorf("heap used %v total %v limit %v", s.HeapUsed, s.HeapTotal, dev.JSHeapSizeLimit)
	}
	return nil
}

// liveEdgeMedia are the discrete matchMedia answers measured in Edge (capture
// identity.json) where they differ from the Mac table. The dark scheme is the
// same as the Mac's; the panel is sRGB-only and not HDR (row 321: "standard").
var liveEdgeMedia = map[string]bool{
	"(color-gamut: p3)": false, "(color-gamut: rec2020)": false, "(color-gamut: srgb)": true,
	"(dynamic-range: high)": false, "(dynamic-range: standard)": true,
}

// liveApplyEdge turns the Mac fixture tables into this PC's Edge.
func liveApplyEdge(s liveSession) {
	dev := s.device()
	nav := bootstrapBrowserFixture["navigator"]
	nav["userAgent"], nav["platform"], nav["language"] = liveEdgeUA, "Win32", "en-US"
	liveSetIntlLocale("en-US")
	brands := uaBrandsDom(158, "Microsoft Edge")
	// Navigator.prototype in Edge (capture navigator-screen.json): 71 own
	// names against the Mac Chrome's 84 — no Protected Audience; relative
	// order otherwise the same.
	gone := map[string]bool{}
	for _, name := range []string{"deprecatedRunAdAuctionEnforcesKAnonymity", "protectedAudience",
		"adAuctionComponents", "runAdAuction", "canLoadAdAuctionFencedFrame", "clearOriginJoinedAdInterestGroups",
		"createAuctionNonce", "joinAdInterestGroup", "leaveAdInterestGroup", "updateAdInterestGroups",
		"deprecatedReplaceInURN", "deprecatedURNToURL", "getInterestGroupAdAuctionData"} {
		gone[name] = true
	}
	chromeNavigatorProtoOwn = liveMobileWithout(chromeNavigatorProtoOwn, gone)
	members := make([]chromeMemberEntry, 0, len(chromeNavigatorMembers))
	for _, member := range chromeNavigatorMembers {
		if !gone[member.Name] {
			members = append(members, member)
		}
	}
	chromeNavigatorMembers = members
	extra := make([]domKV, 0, len(domNavigatorExtra))
	for _, kv := range domNavigatorExtra {
		if gone[kv.K] {
			continue
		}
		switch kv.K {
		case "languages":
			kv.V = []any{"en-US", "en"}
		case "appVersion":
			kv.V = liveEdgeAppVersion
		case "userAgentData":
			kv.V = domObj{{"brands", brands}, {"mobile", false}, {"platform", "Windows"},
				{"getHighEntropyValues", domFn{Name: "getHighEntropyValues", Len: 1, Kind: "resolve", Value: domObj{
					{"architecture", "x86"}, {"bitness", "64"}, {"mobile", false}, {"model", ""}, {"platform", "Windows"},
					{"platformVersion", "19.0.0"}, {"uaFullVersion", "158.0.4370.61"}, {"wow64", false}}}}}
		}
		extra = append(extra, kv)
	}
	domNavigatorExtra = extra
	// Edge has no Protected Audience either: Request carries no
	// adAuctionHeaders (rows 31, 406).
	liveRequestInitMembers = liveMobileWithout(liveRequestInitMembers, map[string]bool{"adAuctionHeaders": true})

	liveRetable(liveEdgeIframeOwnOrder, liveEdgeIframeKeys, liveEdgeShapeExtra, liveEdgeStyleKeys, func(list []string) []string {
		return liveMobileInsertAfter(list, "fetchLater", "getDigitalGoodsService")
	})
	// A maximised window sits at the screen origin (rows 77, 105: 0).
	for _, name := range []string{"screenX", "screenY", "screenLeft", "screenTop"} {
		liveWindowPrimitiveValues[name] = vm.LivePrimitive(vm.Number(0))
	}
	for q, v := range liveEdgeMedia {
		liveMediaMeasured[q] = v
	}

	// WebGL2 on the Radeon Vega 6 through D3D11, capture webgl.json.
	domGLStrings[37445], domGLStrings[37446] = dev.GLUnmaskedVendor, dev.GLUnmaskedRenderer
	for id, v := range map[int]float64{3379: 16384, 3408: 4, 3410: 8, 3411: 8, 3412: 8, 3413: 8, 3414: 24, 3415: 0,
		32883: 2048, 34024: 16384, 34076: 16384, 34852: 8, 34921: 16, 34930: 16, 35071: 2048, 35374: 24,
		35375: 24, 35377: 212992, 35379: 200704, 35660: 16, 35661: 32, 36063: 8, 36183: 8, 36347: 4096,
		36348: 30, 36349: 1024} {
		liveGLRealNumbers[id] = v
		if _, ok := domGLNumbers[id]; ok {
			domGLNumbers[id] = v
		}
	}
	liveGLRealArrays[3386] = []float64{32767, 32767}
	liveGLRealArrays[33901] = []float64{1, 1024}
	liveGLRealArrays[33902] = []float64{1, 1}
	liveGLExtensions = []string{"EXT_clip_control", "EXT_color_buffer_float", "EXT_color_buffer_half_float",
		"EXT_conservative_depth", "EXT_depth_clamp", "EXT_disjoint_timer_query_webgl2", "EXT_float_blend",
		"EXT_polygon_offset_clamp", "EXT_render_snorm", "EXT_texture_compression_bptc", "EXT_texture_compression_rgtc",
		"EXT_texture_filter_anisotropic", "EXT_texture_mirror_clamp_to_edge", "EXT_texture_norm16",
		"KHR_parallel_shader_compile", "NV_shader_noperspective_interpolation", "OES_draw_buffers_indexed",
		"OES_sample_variables", "OES_shader_multisample_interpolation", "OES_texture_float_linear", "OVR_multiview2",
		"WEBGL_blend_func_extended", "WEBGL_clip_cull_distance", "WEBGL_compressed_texture_s3tc",
		"WEBGL_compressed_texture_s3tc_srgb", "WEBGL_debug_renderer_info", "WEBGL_debug_shaders", "WEBGL_lose_context",
		"WEBGL_multi_draw", "WEBGL_polygon_mode", "WEBGL_provoking_vertex", "WEBGL_stencil_texturing"}

	// 324 voices (capture speech.json), the Windows fonts of the probe list
	// (capture fonts.json), the audio value (row 106 and capture agree).
	liveSpeechVoices = liveEdgeVoices
	for family := range liveFontsPresent {
		liveFontsAbsent[family] = true
		delete(liveFontsPresent, family)
	}
	for _, family := range []string{"Cambria Math", "Leelawadee UI", "Nirmala UI", "Segoe Fluent Icons"} {
		liveFontsPresent[family] = true
		delete(liveFontsAbsent, family)
	}
	liveMeasuredAudioFingerprint = 124.04347776696522
	liveInputWebkitEntries = true
	liveSameOriginFrameProbes = false // measured on twitch (cross-site) only
	// Timing (CLAUDE.md §8.5). At 1 us per VM step the 26 rows both bodies
	// time sit at a median 1.14x of Edge's, so 1.14; native costs are the
	// gaps on the rows only Edge timed.
	liveMobileStepMicros = 1.14
	liveMobileHostCost = liveEdgeHostCostFor(s)
	liveAudioLiveChannels = 2
	liveResourceIPSEntry, liveIPSThroughput = true, 142 // row 367
	liveAudioBaseLatency = 0.01                         // row 172; the Mac reports 256/48000
	liveEdgeGeometry()
	// Windows system colours (dark scheme), the seven that differ from the
	// Mac table, from Edge's own row 295.
	for _, name := range []string{"ButtonFace", "ButtonHighlight", "ButtonShadow", "ThreeDFace"} {
		liveSystemColors[name] = "rgb(240, 240, 240)"
	}
	liveSystemColors["GrayText"] = "rgb(109, 109, 109)"
	liveSystemColors["Highlight"] = "rgb(0, 120, 215)"
	liveSystemColors["HighlightText"] = "rgb(255, 255, 255)"
	// Inside the cross-site /fp iframe Edge reports Notification.permission
	// "denied" (row 336 files `not` under d) and its permissions.query sweep
	// answers by Permissions Policy, not by the top-level state (row 338):
	// seventeen names denied, seven granted, four prompt. The Mac table was
	// measured same-origin (sso) and says prompt/granted for many of these.
	liveMobileNotificationDenied = true
	for _, name := range []string{"camera", "clipboard-read", "clipboard-write", "captured-surface-control",
		"display-capture", "geolocation", "idle-detection", "local-fonts", "local-network", "local-network-access",
		"loopback-network", "microphone", "midi", "notifications", "periodic-background-sync", "screen-wake-lock",
		"window-management"} {
		liveMeasuredPermissionStates[name] = "denied"
	}
	for _, name := range []string{"accelerometer", "background-sync", "gyroscope", "keyboard-lock", "magnetometer",
		"payment-handler", "pointer-lock"} {
		liveMeasuredPermissionStates[name] = "granted"
	}
	for _, name := range []string{"background-fetch", "persistent-storage", "storage-access", "top-level-storage-access"} {
		liveMeasuredPermissionStates[name] = "prompt"
	}
}

// liveEdgeGeometry writes this PC's element boxes (Segoe UI, DPR 1) into the
// geometry tables, read from Edge's own decrypted rows; which row is which
// probe was settled by marking each probe and replaying (CLAUDE.md §8.4).
// Text-presentation glyphs: 〰︎ and ⬅︎ 112x135, ⬆︎ 67x135, ⚪︎ 96x135, ‼︎ as the
// Mac (62x117); every emoji-presentation glyph 149x135. search/password/tel
// are 177x21 outside, 169x17 inside; time is 98x24 / 94x20. Everything else
// agrees with the Mac rows already.
func liveEdgeGeometry() {
	glyph := map[string][2]float64{"〰︎": {112, 135}, "⬅︎": {112, 135}, "⬆︎": {67, 135}, "⚪︎": {96, 135}}
	for id, row := range liveGeometryTable {
		parts := strings.Split(id, "|")
		switch {
		case strings.HasPrefix(id, "input|button|100px|revert|"):
			value := parts[len(parts)-1]
			if size, ok := glyph[value]; ok {
				row[0], row[1] = size[0], size[1]
			} else if strings.HasSuffix(value, "\ufe0f") {
				row[0], row[1] = 149, 135
			} else {
				continue
			}
		case strings.HasPrefix(id, "input|search|") || strings.HasPrefix(id, "input|password|") || strings.HasPrefix(id, "input|tel|"):
			row = [4]float64{169, 17, 177, 21}
		case strings.HasPrefix(id, "input|time|"):
			row = [4]float64{94, 20, 98, 24}
		default:
			continue
		}
		liveGeometryTable[id] = row
	}
}

// liveEdgeHostCostFor is this PC's native-time model: first Intl.NumberFormat
// ~10 ms (row 126: 10.8), first Intl.DateTimeFormat ~4 (row 30: 4.8), the
// audio render ~15 on top of the step clock (row 106: 22.4). A drawn session
// jitters each figure.
func liveEdgeHostCostFor(s liveSession) func(string, []vm.LiveValue) float64 {
	jitter := func() float64 { return 1 }
	if !s.Static {
		rng := mrand.New(mrand.NewPCG(s.Seed^0x7f4a7c15, s.Seed+0x9e3779b9))
		jitter = func() float64 { return 0.75 + rng.Float64()*0.6 }
	}
	first := map[string]bool{}
	return func(api string, _ []vm.LiveValue) float64 {
		seen := first[api]
		first[api] = true
		once := func(firstCost, later float64) float64 {
			if !seen {
				return firstCost * jitter()
			}
			return later * jitter()
		}
		switch api {
		case "Intl.NumberFormat":
			return once(10, 0.2)
		case "Intl.DateTimeFormat":
			return once(4, 0.9)
		case "OfflineAudioContext.startRendering.rendered":
			return 15 * jitter()
		}
		return 0
	}
}
