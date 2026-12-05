package main

// Discrete matchMedia answers measured in installed headed real Google Chrome
// 155 on SSO, webdriver:false. Private provenance:
// evidence/2026-10-21/sso-reload/measure-queries/matchmedia.json.
// Viewport/range values are computed from declared geometry, not copied from
// the capture's different viewport. Unmeasured queries remain reported.
var liveMediaMeasured = map[string]bool{
	"(any-hover: hover)":           true,
	"(any-hover: none)":            false,
	"(any-pointer: coarse)":        false,
	"(any-pointer: fine)":          true,
	"(any-pointer: none)":          false,
	"(color-gamut: p3)":            true,
	"(color-gamut: rec2020)":       false,
	"(color-gamut: srgb)":          true,
	"(device-posture: continuous)": true,
	"(device-posture: folded)":     false,
	"(dynamic-range: high)":        true,
	"(dynamic-range: standard)":    true,
	"(forced-colors: active)":      false,
	"(forced-colors: none)":        true,
	"(hover: hover)":               true,
	"(hover: none)":                false,
	"(inverted-colors: inverted)":  false,
	"(inverted-colors: none)":      false,
	"(pointer: coarse)":            false,
	"(pointer: fine)":              true,
	"(pointer: none)":              false,
	// RE-MEASURED 2026-10-21 in real headed Chrome 155 on the live origin
	// (evidence/2026-10-21/boundary/scheme.json): the system is in DARK mode
	// now, so these two are the reverse of the earlier capture. Both of
	// today's real-browser /tl reference bodies contain the row ["dark"],
	// which is what sent me to re-measure; our table said light and the row
	// was missing.
	//
	// Like the screen block, this is an environment value that CHANGED between
	// sessions, not a mistake that was always wrong. Every other media answer
	// in this table was re-checked in the same pass and still agrees.
	"(prefers-color-scheme: dark)":                  true,
	"(prefers-color-scheme: light)":                 false,
	"(prefers-contrast: custom)":                    false,
	"(prefers-contrast: less)":                      false,
	"(prefers-contrast: more)":                      false,
	"(prefers-contrast: no-preference)":             true,
	"(prefers-reduced-motion: no-preference)":       true,
	"(prefers-reduced-motion: reduce)":              false,
	"(prefers-reduced-transparency: no-preference)": true,
	"(prefers-reduced-transparency: reduce)":        false,
	"(update: fast)":                                true,
	"(update: none)":                                false,
	"(update: slow)":                                false,
	"(video-dynamic-range: high)":                   false,
	"(video-dynamic-range: standard)":               false,
}
