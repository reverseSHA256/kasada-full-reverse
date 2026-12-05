package main

// window.matchMedia, and the MediaQueryList it returns.
//
// matchMedia was an existence-only WINDOW STUB: livewindowsurface.go installs
// every declared window member of kind "function" as a recorder that returns
// `undefined`. So `matchMedia("(hover: none)")` answered undefined, the
// collector's `.matches` read threw, the VM caught it, and the feature was
// abandoned.
//
// The cost of that is visible in the trace and in the body. The program probes
// 29 media features, and exactly ONE candidate value appears per feature:
//
//	(hover: none) (any-hover: none) (pointer: none) (any-pointer: none)
//	(orientation: portrait) (display-mode: browser) (color-gamut: srgb)
//	(dynamic-range: standard) (video-dynamic-range: standard)
//	(forced-colors: none) (inverted-colors: none) (prefers-color-scheme: light)
//	(prefers-contrast: no-preference) (prefers-reduced-motion: no-preference)
//	(prefers-reduced-transparency: no-preference) (scripting: none)
//	(update: none) (overflow-block: none) (overflow-inline: none)
//	(device-posture: continuous)  + nine numeric range probes
//
// One candidate each is the signature of a loop that cannot tell a match from a
// miss: a real browser answers false to `(hover: none)` on a Mac and the loop
// then tries `(hover: hover)`, which is why the captured body carries "hover",
// "fine", "no-preference", "scroll", "browser", "fast" and "srgb" and ours
// carries none of them.
//
// This installs a real MediaQueryList so `.matches` is a boolean rather than a
// throw. The ANSWERS come from a measured table and nothing else: an unmeasured
// query is recorded in liveMediaUnmeasured and answered false, exactly as
// liveCanvasPixels refuses an unmeasured size, so a gap stays visible instead
// of becoming an invented capability.

import (
	"regexp"
	"sort"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveMediaUnmeasured records every query asked that the measurement does not
// cover, so the run report can name them instead of hiding a false answer.
var liveMediaUnmeasured = map[string]int{}

// liveMediaMatchesFor answers from the measured table, and reports whether the
// query was measured at all.
func liveMediaMatchesFor(query string) (bool, bool) {
	// Range features are computed from declared geometry before the table is
	// consulted: they need no measurement of their own.
	if matches, handled := liveMediaRangeMatch(query); handled {
		return matches, true
	}
	// Then the discrete features whose answer is definitional for this context.
	if matches, handled := liveMediaDerivedMatch(query); handled {
		return matches, true
	}
	matches, ok := liveMediaMeasured[query]
	if !ok {
		liveMediaUnmeasured[query]++
		return false, false
	}
	return matches, true
}

// liveMediaUnmeasuredReport lists the unmeasured queries with their counts.
func liveMediaUnmeasuredReport() []map[string]any {
	if len(liveMediaUnmeasured) == 0 {
		return nil
	}
	names := make([]string, 0, len(liveMediaUnmeasured))
	for name := range liveMediaUnmeasured {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		out = append(out, map[string]any{"query": name, "asked": liveMediaUnmeasured[name]})
	}
	return out
}

// installLiveMatchMedia replaces the undefined-returning window stub.
func installLiveMatchMedia(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	newList, err := liveMediaQueryListFactory(r, record)
	if err != nil {
		return err
	}

	matchMedia, err := r.NativeFunction("matchMedia", 1, false,
		func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			query := ""
			if len(a) > 0 {
				text, e := r.Coercion.ToString(a[0])
				if e != nil {
					return vm.LiveValue{}, e
				}
				query = string(text)
			}
			matches, measured := liveMediaMatchesFor(query)
			record("window.matchMedia", []vm.LiveValue{str(query),
				vm.LivePrimitive(vm.Bool(matches)), vm.LivePrimitive(vm.Bool(measured))})

			return newList(query, matches)
		})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("matchMedia"),
		vm.LiveProperty{Value: vm.LiveValue{Object: matchMedia},
			Writable: true, Enumerable: true, Configurable: true})
	return err
}

// liveMediaRangePattern matches the RANGE media features the program probes,
// in the `(feature OP value[unit])` form it builds them: it binary-searches
// each one, so it asks `(width = 0px)`, `(width < 0px)`, `(width = 8000px)`,
// `(width > 8000px)` and narrows.
var liveMediaRangePattern = regexp.MustCompile(
	`^\(([a-z-]+)\s*(<=|>=|<|>|=)\s*(-?[0-9]*\.?[0-9]+)(px|dpi|dppx|dpcm)?\)$`)

var liveMediaMinMaxPattern = regexp.MustCompile(
	`^\((min|max)-([a-z-]+):\s*(-?[0-9]*\.?[0-9]+)(px|dpi|dppx|dpcm)?\)$`)

// liveMediaRangeMatch evaluates a range media feature from values this fixture
// ALREADY declares, and reports whether it handled the query.
//
// This is arithmetic on measured inputs, not a new measurement: the window is
// 1920x969 and the screen 2560x1440 with colorDepth 30 and devicePixelRatio 1,
// all in bootstrapBrowserFixture, and the CSS definitions of these features are
// fixed. So answering them invents nothing, and it is what lets the program's
// binary search converge on the real width, height and resolution instead of
// abandoning the feature.
//
// Features whose value this fixture does not declare are NOT answered here;
// they fall through to the measured table and are reported unmeasured.
func liveMediaRangeMatch(query string) (bool, bool) {
	parts := liveMediaRangePattern.FindStringSubmatch(query)
	if parts == nil {
		// The same measured probes also use the min-/max- spelling. Reduce it
		// to the existing comparison against declared geometry, so answers do
		// not accidentally depend on the reference capture's viewport size.
		bound := liveMediaMinMaxPattern.FindStringSubmatch(query)
		if bound == nil {
			return false, false
		}
		op := ">="
		if bound[1] == "max" {
			op = "<="
		}
		return liveMediaRangeMatch("(" + bound[2] + " " + op + " " + bound[3] + bound[4] + ")")
	}
	feature, operator, unit := parts[1], parts[2], parts[4]
	asked, err := strconv.ParseFloat(parts[3], 64)
	if err != nil {
		return false, false
	}
	screen := bootstrapBrowserFixture["screen"]
	number := func(from map[string]any, name string) (float64, bool) {
		if from == nil {
			return 0, false
		}
		v, ok := from[name].(float64)
		return v, ok
	}
	// The window-level numbers live in bootstrapWindowGetters, not in
	// bootstrapBrowserFixture: they are read as GLOBALS rather than as members
	// of a window object, so they are declared separately.
	windowNumber := func(name string) (float64, bool) {
		v, ok := bootstrapWindowGetters[name]
		return v, ok
	}
	innerWidth, haveInnerWidth := windowNumber("innerWidth")
	innerHeight, haveInnerHeight := windowNumber("innerHeight")
	screenWidth, haveScreenWidth := number(screen, "width")
	screenHeight, haveScreenHeight := number(screen, "height")
	ratio, haveRatio := windowNumber("devicePixelRatio")
	depth, haveDepth := number(screen, "colorDepth")

	var actual float64
	switch feature {
	case "width":
		if !haveInnerWidth {
			return false, false
		}
		actual = innerWidth
	case "height":
		if !haveInnerHeight {
			return false, false
		}
		actual = innerHeight
	case "device-width":
		if !haveScreenWidth {
			return false, false
		}
		actual = screenWidth
	case "device-height":
		if !haveScreenHeight {
			return false, false
		}
		actual = screenHeight
	// Ratios compare by cross-multiplication, as Chromium's evaluator does
	// (width * den vs height * num), so a 0x0 viewport is "equal" to every
	// ratio and neither less nor greater — the hidden /fp iframe's answer
	// (decrypted real body row 51 = 0.25, §11.71).
	case "aspect-ratio":
		if !haveInnerWidth || !haveInnerHeight {
			return false, false
		}
		actual, asked = innerWidth, asked*innerHeight
	case "device-aspect-ratio":
		if !haveScreenWidth || !haveScreenHeight {
			return false, false
		}
		actual, asked = screenWidth, asked*screenHeight
	case "resolution":
		if !haveRatio {
			return false, false
		}
		// 1 CSS inch is 96 CSS px by definition, so dppx -> dpi is x96.
		actual = ratio * 96
		if unit == "dppx" {
			actual = ratio
		}
	case "color":
		if !haveDepth {
			return false, false
		}
		// `color` is BITS PER COMPONENT, so a 30-bit display answers 10.
		actual = depth / 3
	case "color-index", "monochrome":
		// A colour display reports 0 for both: no indexed palette, not greyscale.
		actual = 0
	default:
		return false, false
	}
	switch operator {
	case "=":
		return actual == asked, true
	case "<":
		return actual < asked, true
	case ">":
		return actual > asked, true
	case "<=":
		return actual <= asked, true
	case ">=":
		return actual >= asked, true
	}
	return false, false
}

// liveMediaDerivedPattern matches the DISCRETE features whose answer follows
// from this realm's own situation rather than from the device.
var liveMediaDerivedPattern = regexp.MustCompile(`^\(([a-z-]+):\s*([a-z-]+)\)$`)

// liveMediaDerivedMatch answers the discrete media features that are
// DEFINITIONAL here, and reports whether it handled the query.
//
// Four features, and each one's answer is a fact about the context the program
// is running in, not a property of the hardware. They are kept separate from
// liveMediaMeasured precisely so the distinction stays visible: nothing in this
// function is a measurement, and nothing in it is a guess about a device.
//
//   - `scripting`: enabled. The feature reports whether script runs, and this
//     code only executes because it does. `none` and `initial-only` are
//     answerable false on that ground alone.
//   - `display-mode`: browser. The /fp document is an ordinary iframe in an
//     ordinary tab, not an installed application, and `browser` is the CSS
//     definition of exactly that. The other five values describe installed or
//     fullscreen presentations this realm does not model.
//   - `orientation`: from the declared viewport. 1920 wide by 969 high is
//     landscape by the CSS definition (width >= height), so this is the same
//     arithmetic liveMediaRangeMatch does, on the same numbers.
//   - `overflow-block` / `overflow-inline`: scroll. A scrollable HTML viewport
//     is what `scroll` means; `paged` and `optional-paged` describe print and
//     paged media, and `none` describes a context that cannot overflow at all.
//
// Anything else falls through to the measured table.
func liveMediaDerivedMatch(query string) (bool, bool) {
	parts := liveMediaDerivedPattern.FindStringSubmatch(query)
	if parts == nil {
		return false, false
	}
	feature, value := parts[1], parts[2]
	switch feature {
	case "scripting":
		return value == "enabled", true
	case "display-mode":
		return value == "browser", true
	case "overflow-block", "overflow-inline":
		return value == "scroll", true
	case "orientation":
		width, haveWidth := bootstrapWindowGetters["innerWidth"]
		height, haveHeight := bootstrapWindowGetters["innerHeight"]
		if !haveWidth || !haveHeight {
			return false, false
		}
		// Media Queries 4: portrait when height >= width, else landscape. The
		// hidden 0x0 /fp iframe is therefore portrait (real body row 155).
		if height >= width {
			return value == "portrait", true
		}
		return value == "landscape", true
	}
	return false, false
}
