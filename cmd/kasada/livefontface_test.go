package main

import "testing"

// The 904 program probes 20 local fonts with the FontFace API:
//
//	new FontFace(name, 'local("' + name + '")').load()
//
// and uses resolve/reject as the presence signal. window.FontFace was only a
// window-surface stub returning undefined, so `new FontFace(...)` was undefined
// and every `.load()` threw — 51 caught throws and a fingerprint field that
// never filled.
//
// Which fonts resolve is a real fingerprint, so it was MEASURED rather than
// chosen: each of the 20 was loaded for real in Chrome 152 on macOS, the same
// headless Chrome whose /tl the live host accepted. 7 resolve; the other 13
// reject with a DOMException named NetworkError, message "A network error
// occurred.", and leave status "error".

func TestLiveFontPresenceMatchesTheChromeMeasurement(t *testing.T) {
	present := []string{"Futura Bold", "Galvji", "Geneva", "Helvetica Neue",
		"InaiMathi Bold", "Luminari", "PingFang HK Light"}
	absent := []string{"Cambria Math", "Droid Sans Mono", "Gentium Book Basic",
		"HoloLens MDL2 Assets", "KACSTOffice", "Leelawadee UI", "MS Outlook",
		"Nirmala UI", "Noto Color Emoji", "Roboto", "Segoe Fluent Icons",
		"Ubuntu", "ZWAdobeF"}
	if got := len(present) + len(absent); got != 20 {
		t.Fatalf("the probe covers 20 fonts, this test lists %d", got)
	}
	for _, name := range present {
		if !liveFontPresent(name) {
			t.Errorf("%q was measured as present in Chrome", name)
		}
	}
	for _, name := range absent {
		if liveFontPresent(name) {
			t.Errorf("%q was measured as absent in Chrome", name)
		}
	}
	// A font the probe never asks about must not be claimed as present.
	for _, name := range []string{"", "Totally Made Up Font", "Arial"} {
		if liveFontPresent(name) {
			t.Errorf("%q is not in the measurement and must not report present", name)
		}
	}
}

func TestLiveFontFamilySerialisationMatchesChrome(t *testing.T) {
	// Chrome's FontFace.family getter serialises as a CSS family name: a bare
	// identifier stays bare, anything with a space is quoted.
	for _, c := range []struct{ in, want string }{
		{"Galvji", "Galvji"},
		{"Geneva", "Geneva"},
		{"Luminari", "Luminari"},
		{"Futura Bold", `"Futura Bold"`},
		{"Helvetica Neue", `"Helvetica Neue"`},
		{"InaiMathi Bold", `"InaiMathi Bold"`},
		{"PingFang HK Light", `"PingFang HK Light"`},
	} {
		if got := liveFontFamily(c.in); got != c.want {
			t.Errorf("liveFontFamily(%q) = %q, want %q (measured in Chrome 152)", c.in, got, c.want)
		}
	}
}
