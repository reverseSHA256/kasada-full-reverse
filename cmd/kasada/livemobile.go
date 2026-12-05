package main

import (
	"fmt"
	"math"
	mrand "math/rand/v2"
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveMobile is what a phone adds to liveDevice. Every value was MEASURED on
// the user's own phone in its own Chrome, by hand, with no CDP: the capture
// page (-mode phone-capture, config/devices/phone-nothing2a/) and the phone's NetLog,
// whose /tl body our VM decrypts offline (remaining.md §11.92b). The decrypted
// rows are the authority; the capture page fills in what a row only hashes.
type liveMobile struct {
	Platform         string
	MaxTouchPoints   float64
	DevicePixelRatio float64
	// CSS screen size in portrait and the bars the OS reserves from it.
	ScreenWidth, ScreenHeight, AvailHeight, AvailTop float64
	Model, PlatformVersion, FullVersion              string
}

// liveMobileSessionCoherent rejects a session this phone could not report.
func liveMobileSessionCoherent(s liveSession) error {
	dev := s.device()
	m := dev.Mobile
	switch {
	case s.ScreenWidth != m.ScreenWidth || s.ScreenHeight != m.ScreenHeight:
		return fmt.Errorf("screen %vx%v is not %s's panel", s.ScreenWidth, s.ScreenHeight, dev.Name)
	case s.BatteryLevel <= 0 || s.BatteryLevel > 1:
		return fmt.Errorf("battery level %v", s.BatteryLevel)
	case s.HeapUsed <= 0 || s.HeapUsed > s.HeapTotal || s.HeapTotal > dev.JSHeapSizeLimit:
		return fmt.Errorf("heap used %v total %v limit %v", s.HeapUsed, s.HeapTotal, dev.JSHeapSizeLimit)
	}
	return nil
}

func init() {
	liveDevicePool = append(liveDevicePool, liveDevice{
		Name:               "Nothing Phone 2a",
		Cores:              8,
		DeviceMemory:       8,
		JSHeapSizeLimit:    2060000000,
		GLUnmaskedVendor:   "Google Inc. (ARM)",
		GLUnmaskedRenderer: "ANGLE (ARM, Mali-G610 MC4, OpenGL ES 3.2)",
		ColorDepths:        []float64{24},
		Mobile: &liveMobile{
			Platform: "Linux armv81", MaxTouchPoints: 5, DevicePixelRatio: 2.625,
			ScreenWidth: 413, ScreenHeight: 919, AvailHeight: 847, AvailTop: 48,
			Model: "A142", PlatformVersion: "16.0.0", FullVersion: "159.0.8154.58",
		},
		Tag: "phone", UA: liveAndroidUA, UAMajor: 159, AcceptLanguage: liveAndroidAcceptLanguage,
		Hints: liveAndroidClientHints, InMix: true,
		Static: staticMobileSession, Draw: liveDrawMobileSession, Coherent: liveMobileSessionCoherent,
		Apply: liveApplyMobile,
	})
	// Pool order is part of the interface (LIVE_FP_DEVICE, saved specs): Mac
	// 0, phone 1, Edge 2. Devices are appended HERE, in order, never from
	// their own init (file-name order would decide the index).
	liveDevicePool = append(liveDevicePool, liveEdgeDevice())
}

// liveForcedDevice reads LIVE_FP_DEVICE: the pool index this process must use.
func liveForcedDevice() (int, bool) {
	v := os.Getenv("LIVE_FP_DEVICE")
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n >= len(liveDevicePool) {
		return 0, false
	}
	return n, true
}

// staticMobileSession is the phone exactly as it was measured, the row-diff
// reference for device d.
func staticMobileSession(d int) liveSession {
	m := liveDevicePool[d].Mobile
	s := staticLiveSession()
	s.Device = d
	s.ScreenWidth, s.ScreenHeight = m.ScreenWidth, m.ScreenHeight
	s.AvailWidth, s.AvailHeight, s.AvailLeft, s.AvailTop = m.ScreenWidth, m.AvailHeight, 0, m.AvailTop
	s.ColorDepth = 24
	s.OuterWidth, s.OuterHeight = m.ScreenWidth, m.ScreenHeight
	s.RTT, s.Downlink = 50, 10
	s.BatteryCharging, s.BatteryLevel, s.BatteryChargingTime, s.BatteryDischargingTime = false, 0.66, -1, 17776
	// performance.memory on Android is bucketed to 100,000 (rows 184, 405).
	s.HeapTotal, s.HeapUsed = 33100000, 20500000
	return s
}

// liveDrawMobileSession draws what differs between two users of this phone.
// The screen is the panel's, so it is not drawn; a phone has one.
func liveDrawMobileSession(rng *mrand.Rand, seed uint64, d int) liveSession {
	s := staticMobileSession(d)
	s.Seed, s.Static = seed, false
	between := func(lo, hi int) float64 { return float64(lo + rng.IntN(hi-lo+1)) }
	s.RTT = liveQuantizeRTT(float64(rng.IntN(240) + 25))
	if rng.IntN(2) == 0 {
		s.Downlink = 10
	} else {
		s.Downlink = liveQuantizeDownlink(float64(rng.IntN(10500) + 1500))
	}
	if rng.IntN(3) == 0 {
		s.BatteryCharging, s.BatteryLevel = true, between(20, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = math.Round((1-s.BatteryLevel)*5400), -1
	} else {
		s.BatteryCharging, s.BatteryLevel = false, between(15, 99)/100
		s.BatteryChargingTime, s.BatteryDischargingTime = -1, math.Round(s.BatteryLevel*27000)
	}
	s.HeapUsed = between(160, 260) * 100000
	s.HeapTotal = s.HeapUsed + between(40, 140)*100000
	s.RTC = liveDrawRTC(rng)
	return s
}

// liveMobileMedia are the discrete matchMedia answers measured on the phone
// (capture identity.json), for the queries the desktop table also answers.
// prefers-contrast and prefers-reduced-transparency are THIS user's settings.
var liveMobileMedia = map[string]bool{
	"(pointer: coarse)": true, "(pointer: fine)": false, "(pointer: none)": false,
	"(any-pointer: coarse)": true, "(any-pointer: fine)": true, "(any-pointer: none)": false,
	"(hover: hover)": false, "(hover: none)": true,
	"(any-hover: hover)": false, "(any-hover: none)": true,
	"(prefers-color-scheme: dark)": false, "(prefers-color-scheme: light)": true,
	"(prefers-contrast: more)": true, "(prefers-contrast: no-preference)": false,
	"(prefers-contrast: less)": false, "(prefers-contrast: custom)": false,
	"(prefers-reduced-transparency: reduce)": true, "(prefers-reduced-transparency: no-preference)": false,
	"(color-gamut: srgb)": true, "(color-gamut: p3)": false, "(color-gamut: rec2020)": false,
	"(dynamic-range: high)": true, "(dynamic-range: standard)": true,
}

// liveApplyMobile turns the desktop fixture tables into the phone's. It runs
// once, after liveApplySession has installed the session numbers.
func liveApplyMobile(s liveSession) {
	dev := s.device()
	m := dev.Mobile
	nav := bootstrapBrowserFixture["navigator"]
	nav["userAgent"], nav["platform"], nav["language"] = liveAndroidUA, m.Platform, "en-IN"
	screen := bootstrapBrowserFixture["screen"]
	chromeOrientationType = "portrait-primary"
	screen["orientation"] = domObj{{"type", chromeOrientationType}, {"angle", float64(chromeOrientationAngle)}, {"onchange", nil}}
	bootstrapWindowGetters["devicePixelRatio"] = m.DevicePixelRatio

	brands := uaBrandsDom(159, "Google Chrome")
	for i, kv := range domNavigatorExtra {
		switch kv.K {
		case "languages":
			domNavigatorExtra[i].V = []any{"en-IN", "en-GB", "en-US", "en"}
		case "maxTouchPoints":
			domNavigatorExtra[i].V = m.MaxTouchPoints
		case "appVersion":
			domNavigatorExtra[i].V = liveAndroidAppVersion
		case "pdfViewerEnabled":
			domNavigatorExtra[i].V = false
		case "plugins":
			domNavigatorExtra[i].V = domObj{{"length", 0.0},
				{"item", domFn{Name: "item", Len: 1, Kind: "item"}},
				{"namedItem", domFn{Name: "namedItem", Len: 1, Kind: "namedItem", Field: "name"}},
				{"refresh", domFn{Name: "refresh", Len: 0, Kind: "const"}}}
		case "mimeTypes":
			domNavigatorExtra[i].V = domObj{{"length", 0.0},
				{"item", domFn{Name: "item", Len: 1, Kind: "item"}},
				{"namedItem", domFn{Name: "namedItem", Len: 1, Kind: "namedItem", Field: "type"}}}
		case "connection":
			domNavigatorExtra[i].V = domObj{{"effectiveType", "4g"}, {"rtt", s.RTT}, {"downlink", s.Downlink},
				{"saveData", false}, {"type", "wifi"}}
		case "userAgentData":
			domNavigatorExtra[i].V = domObj{{"brands", brands}, {"mobile", true}, {"platform", "Android"},
				{"getHighEntropyValues", domFn{Name: "getHighEntropyValues", Len: 1, Kind: "resolve", Value: domObj{
					{"architecture", ""}, {"bitness", ""}, {"mobile", true}, {"model", m.Model}, {"platform", "Android"},
					{"platformVersion", m.PlatformVersion}, {"uaFullVersion", m.FullVersion}, {"wow64", false}}}}}
		}
	}
	// Permissions on Android (phone row 16): four desktop-only names are
	// refused, nfc is a real permission. Wording of local-fonts is MEASURED
	// (capture identity.json); the other three are INFERRED from the row's T
	// bucket only, their text is not in any row.
	delete(liveMeasuredPermissionRejections, "nfc")
	liveMeasuredPermissionRejections["local-fonts"] = "Failed to execute 'query' on 'Permissions': Local Fonts Access API is not enabled."
	for _, name := range []string{"captured-surface-control", "keyboard-lock", "pointer-lock"} {
		liveMeasuredPermissionRejections[name] = livePermissionEnumRejection(name)
	}
	// The phone's first eight queries answer; in the 48-name sweep that
	// follows only the first valid name (accelerometer) is answered before the
	// collector's deadline and every other valid name is reported "timeout".
	// The page (m.twitch.tv) shares the renderer's main thread on Android, so
	// the replies queue behind it. One sample; reproduced as measured.
	asked := 0
	liveMobilePermissionPending = func(name string) bool {
		asked++
		return asked > 8 && name != "accelerometer"
	}
	liveMobileStepMicros = 2.7
	liveMobileHostCost = liveMobileHostCostFor(s)
	liveMobileRetable()
	// No desktop font from the probe list is installed (capture fonts.json:
	// every FontFace local() load rejected; rows 208 and 444 are 0).
	for family := range liveFontsPresent {
		liveFontsAbsent[family] = true
		delete(liveFontsPresent, family)
	}
	// System colours, light appearance, from the phone's own row 363: the
	// eight that differ from the desktop table.
	for _, name := range []string{"ActiveBorder", "InactiveBorder", "ThreeDDarkShadow", "ThreeDHighlight",
		"ThreeDLightShadow", "ThreeDShadow", "WindowFrame"} {
		liveSystemColors[name] = "rgb(118, 118, 118)"
	}
	liveSystemColors["Highlight"] = "rgba(51, 181, 229, 0.4)"
	// Android Chrome has no Protected Audience: Request carries no
	// adAuctionHeaders (rows 125, 330).
	liveRequestInitMembers = liveMobileWithout(liveRequestInitMembers, map[string]bool{"adAuctionHeaders": true})
	// No speech voices before a user gesture and no physical keyboard layout
	// (capture speech.json: 0 voices).
	liveSpeechVoices = nil
	liveKeyboardLayout = nil
	liveMeasuredAudioFingerprint = 124.08075415677013 // phone row 65 and capture audio.json agree
	liveMobileGeometry()
	liveInputWebkitEntries = true
	liveAudioLiveChannels = 2
	liveSameOriginFrameProbes = false                   // measured on twitch (cross-site) only
	liveResourceIPSEntry, liveIPSThroughput = true, 153 // phone row 148
	liveMobileNotificationDenied = true
	for i, kv := range domNavigatorExtra {
		if kv.K == "mediaDevices" {
			domNavigatorExtra[i].V = domObj{{"enumerateDevices", domFn{Name: "enumerateDevices", Len: 0, Kind: "pending"}}}
		}
	}
	for q, v := range liveMobileMedia {
		liveMediaMeasured[q] = v
	}

	// WebGL2 on the Mali-G610, capture webgl.json.
	domGLStrings[37445], domGLStrings[37446] = dev.GLUnmaskedVendor, dev.GLUnmaskedRenderer
	for id, v := range map[int]float64{3379: 8192, 3408: 4, 3410: 8, 3411: 8, 3412: 8, 3413: 8, 3414: 24, 3415: 0,
		32883: 8192, 34024: 16383, 34076: 8192, 34852: 8, 34921: 16, 34930: 16, 35071: 4096, 35374: 60,
		35375: 72, 35377: 606208, 35379: 606208, 35660: 16, 35661: 48, 36063: 8, 36183: 4, 36347: 1024,
		36348: 31, 36349: 1024} {
		liveGLRealNumbers[id] = v
		if _, ok := domGLNumbers[id]; ok {
			domGLNumbers[id] = v
		}
	}
	liveGLRealArrays[3386] = []float64{16383, 16383}
	liveGLRealArrays[33901] = []float64{1, 1024}
	liveGLRealArrays[33902] = []float64{1, 4095.9375}
	liveGLExtensions = []string{"EXT_clip_control", "EXT_color_buffer_float", "EXT_color_buffer_half_float",
		"EXT_float_blend", "EXT_texture_filter_anisotropic", "OES_draw_buffers_indexed", "OES_sample_variables",
		"OES_shader_multisample_interpolation", "OES_texture_float_linear", "WEBGL_compressed_texture_astc",
		"WEBGL_compressed_texture_etc", "WEBGL_compressed_texture_etc1", "WEBGL_debug_renderer_info",
		"WEBGL_debug_shaders", "WEBGL_lose_context", "WEBGL_multi_draw", "WEBGL_stencil_texturing"}
}

// liveMobileNotificationDenied: inside the cross-origin /fp iframe Android
// Chrome reports Notification.permission "denied" (phone row 278 files `not`
// under d; a desktop iframe says "default").
var liveMobileNotificationDenied bool

// liveMobilePermissionPending, when set, says a valid permissions.query never
// settles (see liveApplyMobile).
var liveMobilePermissionPending func(name string) bool

// liveMobileStepMicros is the phone's cost of one VM step in microseconds, 0
// on a desktop. FITTED, not read from a spec: at 3 us the collector durations
// our run reports sit at a median 0.89x of the phone's on the 49 rows both
// carry (remaining.md §11.92c), so 2.7.
var liveMobileStepMicros float64

// liveMobileHostCost is the phone's native cost of one host call, in ms, for
// the collectors whose time is spent in the browser rather than in the SDK.
var liveMobileHostCost func(api string, args []vm.LiveValue) float64

// liveMobileHostCostFor is the phone's native-time model. Each figure is the
// gap between the phone's reported collector duration and what the step clock
// alone gives for the same row (remaining.md §11.92c); the first call of an
// API carries its one-off setup (ICU data load, GPU readback, audio graph).
// A drawn session scales every figure by its own jitter so two solves do not
// report identical timings.
func liveMobileHostCostFor(s liveSession) func(string, []vm.LiveValue) float64 {
	jitter := func() float64 { return 1 }
	if !s.Static {
		rng := mrand.New(mrand.NewPCG(s.Seed^0x51ed270b, s.Seed+0x2545f491))
		jitter = func() float64 { return 0.75 + rng.Float64()*0.6 }
	}
	first := map[string]bool{}
	return func(api string, args []vm.LiveValue) float64 {
		seen := first[api]
		first[api] = true
		once := func(firstCost, later float64) float64 {
			if !seen {
				return firstCost * jitter()
			}
			return later * jitter()
		}
		switch api {
		case "Intl.Collator": // row 298: 38.5 ms
			return once(37, 0.3)
		case "Intl.DateTimeFormat": // rows 114 (22.2), 340, 268
			return once(21, 1.1)
		case "Intl.NumberFormat": // row 143: 8.4
			return once(7.4, 0.3)
		case "Intl.PluralRules": // row 286: 1.7
			return once(1.2, 0.3)
		case "ctx2d.getImageData": // row 194: 18.4, first readback
			return once(17, 0.4)
		case "OfflineAudioContext.startRendering.rendered": // row 65: 79.4
			return 58 * jitter()
		case "gl.getParameter":
			// String and range answers cross to the GPU process (rows 220,
			// 443, 260, 76, 352: 1.2-2.7 ms); plain limits are cached (rows
			// 3, 102, 251, 335 carry no duration).
			if len(args) > 1 && (args[1].Object != nil || args[1].Primitive.Kind == vm.KindString) {
				return 1.5 * jitter()
			}
		case "parent.location.origin": // row 242: 1.4, a cross-origin throw
			return 1.2 * jitter()
		}
		return 0
	}
}

func liveMobileWithout(list []string, drop map[string]bool) []string {
	out := make([]string, 0, len(list))
	for _, name := range list {
		if !drop[name] {
			out = append(out, name)
		}
	}
	return out
}

// liveMobileInsertAfter puts each of names after the element `after` (in
// order), keeping every other position.
func liveMobileInsertAfter(list []string, after string, names ...string) []string {
	out := make([]string, 0, len(list)+len(names))
	for _, name := range list {
		out = append(out, name)
		if name == after {
			out = append(out, names...)
		}
	}
	return out
}

// liveMobileRetable swaps the window name tables for the phone's
// (livemobiledata.go, generated from the capture). The clean-iframe own-name
// order is the phone's verbatim: 1,228 names against the desktop's 1,235, and
// not merely a subset — Clipboard and ClipboardItem sit elsewhere. The page
// window adds the same five page-only names in the same places as on desktop
// (0-3 first, KPSDK last; phone row 398 = 1,233). The enumerable lists keep
// the desktop's relative order (verified against the capture) with the two
// desktop-only names gone and the phone's seven inserted where the phone has
// them.
func liveMobileRetable() {
	liveRetable(liveMobileIframeOwnOrder, liveMobileIframeKeys, liveMobileShapeExtra, liveMobileStyleKeys, func(list []string) []string {
		list = liveMobileInsertAfter(list, "caches", "ontouchcancel", "ontouchend", "ontouchmove", "ontouchstart")
		list = liveMobileInsertAfter(list, "fetchLater", "getDigitalGoodsService")
		return liveMobileInsertAfter(list, "viewport", "onorientationchange", "orientation")
	})
	// A phone window sits at the screen origin (rows 208, 444: 0 where the
	// Mac window reports 22, 52).
	for _, name := range []string{"screenX", "screenY", "screenLeft", "screenTop"} {
		liveWindowPrimitiveValues[name] = vm.LivePrimitive(vm.Number(0))
	}
	// Navigator.prototype on Android (capture navigator-screen.json): 69 own
	// names against 84. No Protected Audience, WebHID or protocol handlers;
	// `contacts` follows `gpu`. Relative order is otherwise the desktop's.
	navigatorGone := map[string]bool{}
	for _, name := range []string{"deprecatedRunAdAuctionEnforcesKAnonymity", "protectedAudience", "hid",
		"adAuctionComponents", "runAdAuction", "canLoadAdAuctionFencedFrame", "clearOriginJoinedAdInterestGroups",
		"createAuctionNonce", "joinAdInterestGroup", "leaveAdInterestGroup", "updateAdInterestGroups",
		"deprecatedReplaceInURN", "deprecatedURNToURL", "getInterestGroupAdAuctionData",
		"registerProtocolHandler", "unregisterProtocolHandler"} {
		navigatorGone[name] = true
	}
	chromeNavigatorProtoOwn = liveMobileInsertAfter(liveMobileWithout(chromeNavigatorProtoOwn, navigatorGone), "gpu", "contacts")
	members := make([]chromeMemberEntry, 0, len(chromeNavigatorMembers))
	for _, member := range chromeNavigatorMembers {
		if navigatorGone[member.Name] {
			continue
		}
		members = append(members, member)
		if member.Name == "gpu" {
			members = append(members, chromeMemberEntry{Name: "contacts", Kind: "accessor", Accessor: true, Enumerable: true, Config: true})
		}
	}
	chromeNavigatorMembers = members
	extra := make([]domKV, 0, len(domNavigatorExtra)+1)
	for _, kv := range domNavigatorExtra {
		if navigatorGone[kv.K] {
			continue
		}
		extra = append(extra, kv)
		if kv.K == "gpu" {
			extra = append(extra, domKV{"contacts", domObj{{domToStringTagKey, "ContactsManager"}}})
		}
	}
	domNavigatorExtra = extra
	// window.orientation is 0 in portrait; the touch and orientation handlers
	// are null like every other on* handler.
	liveWindowPrimitiveValues["orientation"] = vm.LivePrimitive(vm.Number(0))
	liveWindowEventHandlerNames = append(liveWindowEventHandlerNames,
		"ontouchcancel", "ontouchend", "ontouchmove", "ontouchstart", "onorientationchange")
}

// liveRetable swaps the window name tables for a device's generated ones:
// the clean-iframe own-name order verbatim, the page window with the same five
// page-only names in the same places (0-3 first, KPSDK last), the enumerable
// lists in the Mac's relative order minus what the device lacks and with
// `insert` adding what it has, the shape table without the Mac-only entries
// plus the device's extras, and the device's CSS property names.
func liveRetable(ownOrder, keys []string, shapeExtra []chromeOwnEntry, styleKeys []string, insert func([]string) []string) {
	onDevice := map[string]bool{}
	for _, name := range ownOrder {
		onDevice[name] = true
	}
	macOnly := map[string]bool{}
	for _, name := range chromeIframeOwnOrder {
		if !onDevice[name] {
			macOnly[name] = true
		}
	}
	chromeIframeOwnOrder = append([]string{}, ownOrder...)
	chromeWindowOwnOrder = append(append([]string{"0", "1", "2", "3"}, ownOrder...), "KPSDK")
	chromeIframeKeys = append([]string{}, keys...)
	enumerable := func(list []string) []string { return insert(liveMobileWithout(list, macOnly)) }
	chromeWindowKeys = enumerable(chromeWindowKeys)
	chromeWindowForIn = enumerable(chromeWindowForIn)
	chromeWindowEnumerableOrder = enumerable(chromeWindowEnumerableOrder)
	shape := make([]chromeOwnEntry, 0, len(chromeWindowShape)+len(shapeExtra))
	for _, entry := range chromeWindowShape {
		if !macOnly[entry.Name] {
			shape = append(shape, entry)
		}
	}
	chromeWindowShape = append(shape, shapeExtra...)
	chromeStyleKeys = append([]string{}, styleKeys...)
}

// liveLineHeight is the computed height of one line of 16px text: 18px on
// the Mac, 18.6667px on the phone (Roboto at DPR 2.625, phone row 14).
var liveLineHeight = "18px"

// liveGeometryRectHeight: getBoundingClientRect heights that are fractional.
// Empty on the desktop, whose rect heights equal offsetHeight.
var liveGeometryRectHeight = map[string]float64{}

// liveMobileGeometry writes the phone's element boxes into the geometry
// tables. Every number is read from the phone's own decrypted /tl rows
// (remaining.md §11.92c); which row belongs to which probe was settled by
// marking each probe with a unique value and replaying. At DPR 2.625 the
// rects are fractional (multiples of 1/2.625 px), which is why a phone row
// reads "191.8095245361328x21.428571701049805" where the Mac says "153x21".
//
// Read from rows: client size of the five text-presentation glyphs and of
// every emoji-presentation glyph (137x119), and rect + client size of the
// eight inputs. NOT in any row and therefore left as the desktop's: offset
// sizes of the glyph buttons, computed heights, the color and range inputs
// (their rows agree with the desktop already).
func liveMobileGeometry() {
	liveLineHeight = "18.6667px"
	glyph := map[string][2]float64{"‼︎": {64, 119}, "〰︎": {112, 147}, "⬅︎": {112, 138}, "⬆︎": {62, 138}, "⚪︎": {92, 138}}
	type box struct{ rectW, rectH, clientW, clientH float64 }
	inputs := map[string]box{
		"time":     {138.85714721679688, 21.14285659790039, 137, 20},
		"search":   {191.8095245361328, 21.428571701049805, 188, 18},
		"password": {191.8095245361328, 21.428571701049805, 188, 18},
		"tel":      {191.8095245361328, 21.428571701049805, 188, 18},
		"file":     {254.85714721679688, 21.428571701049805, 255, 21},
		"reset":    {49.41071701049805, 21.428571701049805, 46, 18},
		"submit":   {57.86309814453125, 21.428571701049805, 54, 18},
		"checkbox": {16, 16, 16, 16},
	}
	for id, row := range liveGeometryTable {
		parts := strings.Split(id, "|")
		switch {
		case strings.HasPrefix(id, "input|button|100px|revert|"):
			value := parts[len(parts)-1]
			if size, ok := glyph[value]; ok {
				row[0], row[1] = size[0], size[1]
			} else if strings.HasSuffix(value, "\ufe0f") {
				row[0], row[1] = 137, 119
			} else {
				continue
			}
		case len(parts) > 3 && parts[0] == "input" && parts[2] == "" && parts[3] == "revert":
			b, ok := inputs[parts[1]]
			if !ok {
				continue
			}
			row = [4]float64{b.clientW, b.clientH, math.Round(b.rectW), math.Round(b.rectH)}
			liveGeometryRectWidth[id], liveGeometryRectHeight[id] = b.rectW, b.rectH
		case strings.HasSuffix(id, "|a|"):
			// The `font: -apple-system-body` line box: computed height (row 14).
			if style, ok := liveComputedStyleTable[id]; ok {
				style["height"] = "18.6667px"
			}
			continue
		default:
			continue
		}
		liveGeometryTable[id] = row
	}
}

// liveInputWebkitEntries: <input>.webkitEntries exists (as an empty array).
// All three measured Chromiums show it (livedomfixture.go): phone row 35,
// Edge row 440, and real Mac Chrome 157 on sso row 7 (-2 x27, 2026-11-16,
// config/devices/mac-chrome). So it is the default, the Mac included.
var liveInputWebkitEntries = true

// The /fp iframe's own resource-timing log. In a real browser it holds ONE
// resource: the ips.js script the document loaded. The program finds it by
// name and reports Math.round(entry.transferSize / entry.duration) — the
// download speed of ips.js in bytes per millisecond (operands: resource,
// filter, name, indexOf "ips.js", Math.round, transferSize, duration). Edge
// row 367 is 142, phone row 148 is 153; without the entry the row is null.
//
// A live solve fills in what OUR download really did (kasadasolve.go: wire
// bytes and elapsed time of the ips leg), so the value agrees with what the
// server saw. A replay has no download, so it uses the device's measured
// speed. Set per device; the Mac profile is untouched until a Mac body shows
// the row (it is certainly a number there too).
var (
	liveResourceIPSEntry bool
	// liveIPSThroughput is the device's measured ips.js speed (bytes/ms),
	// used only when no live download was measured.
	liveIPSThroughput float64
	// liveIPSTransferSize and liveIPSDurationMS are this solve's own ips.js
	// download: bytes on the wire and milliseconds.
	liveIPSTransferSize, liveIPSDurationMS float64
)

// liveIPSResourceEntry is the one PerformanceResourceTiming of the /fp
// iframe. Only name, transferSize and duration are read by the program; the
// rest is the measured entry shape with times kept consistent with them.
func liveIPSResourceEntry(shape livePerfEntryShape) livePerfEntryShape {
	transfer, duration := liveIPSTransferSize, liveIPSDurationMS
	if transfer <= 0 || duration <= 0 {
		if liveIPSThroughput <= 0 {
			return shape
		}
		// A gzip ips.js is ~51% of its source (349,578 of 681,423 bytes
		// measured); Chrome adds 300 bytes of headers to transferSize.
		transfer = 349578 + 300
		duration = math.Round(transfer/liveIPSThroughput*10) / 10
	}
	const start = 12.5
	set := map[string]string{
		"name": liveFPSession.ScriptURL, "startTime": liveFormatNumber(start), "duration": liveFormatNumber(duration),
		"deliveryType": "", "nextHopProtocol": "h2", "renderBlockingStatus": "blocking", "contentEncoding": "gzip",
		"workerStart": "0", "fetchStart": liveFormatNumber(start), "domainLookupStart": liveFormatNumber(start),
		"domainLookupEnd": liveFormatNumber(start), "connectStart": liveFormatNumber(start),
		"secureConnectionStart": liveFormatNumber(start), "connectEnd": liveFormatNumber(start),
		"requestStart": liveFormatNumber(start + 1), "responseStart": liveFormatNumber(start + math.Round(duration*0.4)),
		"firstInterimResponseStart": "0", "finalResponseHeadersStart": liveFormatNumber(start + math.Round(duration*0.4)),
		"responseEnd": liveFormatNumber(start + duration), "transferSize": liveFormatNumber(transfer),
		"encodedBodySize": liveFormatNumber(transfer - 300), "decodedBodySize": liveFormatNumber(math.Round((transfer - 300) / 0.513)),
	}
	fields := make([][2]string, len(shape.Fields))
	copy(fields, shape.Fields)
	for i := range fields {
		if v, ok := set[fields[i][0]]; ok {
			fields[i][1] = v
		}
	}
	shape.Count, shape.Fields = 1, fields
	return shape
}

func liveFormatNumber(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
