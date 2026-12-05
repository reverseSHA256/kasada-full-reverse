package main

// FontFace local-font presence probe.
//
// The 904 program probes 20 local fonts with:
//
//	new FontFace(name, 'local("' + name + '")').load()
//
// and uses resolve/reject as the presence signal. window.FontFace was only a
// window-surface stub returning undefined, so `new FontFace(...)` was undefined
// and every `.load()` threw — 51 caught throws and a fingerprint field that
// never filled.
//
// Which fonts resolve is a real fingerprint, so it is MEASURED, not chosen:
// each of the 20 was loaded for real in Chrome 152 on macOS — the same headless
// Chrome whose /tl the live host accepted (no x-kpsdk-r, x-kpsdk-cr: true).
// Seven resolve; the other thirteen reject with a DOMException named
// NetworkError, message "A network error occurred.", leaving status "error".
//
// The declared platform agrees with the measurement: the fixture's
// navigator.platform is MacIntel and its userAgent is a macOS Chrome, so a
// macOS font set is the consistent answer. Running the same probe on another
// operating system would give a different list, which is exactly the point of
// the field — so this table is tied to the declared platform and is a thing to
// re-measure if that ever changes.
import (
	"sort"
	"strconv"
	"strings"
)

// liveFontsPresent are the probed fonts Chrome 152 on macOS actually loads.
var liveFontsPresent = map[string]bool{
	"Futura Bold":       true,
	"Galvji":            true,
	"Geneva":            true,
	"Helvetica Neue":    true,
	"InaiMathi Bold":    true,
	"Luminari":          true,
	"PingFang HK Light": true,
}

// liveFontsAbsent are the probed fonts Chrome rejected. Kept explicitly so the
// table records the whole measurement rather than only its positive half: a
// font in neither map was never measured.
var liveFontsAbsent = map[string]bool{
	"Cambria Math": true, "Droid Sans Mono": true, "Gentium Book Basic": true,
	"HoloLens MDL2 Assets": true, "KACSTOffice": true, "Leelawadee UI": true,
	"MS Outlook": true, "Nirmala UI": true, "Noto Color Emoji": true,
	"Roboto": true, "Segoe Fluent Icons": true, "Ubuntu": true, "ZWAdobeF": true,
}

// liveFontNetworkErrorName and liveFontNetworkErrorMessage are what Chrome
// rejects an absent local font with.
const (
	liveFontNetworkErrorName    = "NetworkError"
	liveFontNetworkErrorMessage = "A network error occurred."
)

// liveFontPresent reports whether load() resolves for this family. A font that
// was never measured reports absent rather than guessing present, so an
// unmeasured name cannot silently add itself to the fingerprint.
func liveFontPresent(family string) bool { return liveFontsPresent[family] }

// liveFontFamily serialises a family name the way Chrome's FontFace.family
// getter does: a bare CSS identifier stays bare, anything needing quoting is
// quoted. Measured: "Galvji" -> Galvji, "Futura Bold" -> "Futura Bold".
func liveFontFamily(family string) string {
	if family != "" && !strings.ContainsAny(family, " \t\n\r\f\"'\\") {
		return family
	}
	return `"` + strings.ReplaceAll(family, `"`, `\"`) + `"`
}

// liveFontPresentJS renders the presence table as a JS object literal, so the
// oracle fixture and the Go fixture answer from the same measurement.
func liveFontPresentJS() string {
	names := make([]string, 0, len(liveFontsPresent))
	for name := range liveFontsPresent {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = strconv.Quote(name) + ":true"
	}
	return "{" + strings.Join(parts, ",") + "}"
}
