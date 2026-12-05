package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The UA must name the real Chrome major version and nothing else, and every
// derived string must agree with it. The project had drifted to Chrome/145,
// Chrome/152 and Chrome/155 at once across its HTTP legs and its realm
// fixture; Kasada fingerprints the UA together with the headers it issues, so
// disagreement there is a defect, not untidiness.
func TestUserAgentIsOneConsistentChromeVersion(t *testing.T) {
	want := fmt.Sprintf("Chrome/%d.0.0.0", liveChromeMajorVersion)
	if !strings.Contains(liveChromeUA, want) {
		t.Fatalf("liveChromeUA does not carry %q: %s", want, liveChromeUA)
	}
	if !strings.Contains(liveChromeAppVersion, want) {
		t.Fatalf("liveChromeAppVersion does not carry %q: %s", want, liveChromeAppVersion)
	}
	// navigator.appVersion is the UA with "Mozilla/" removed.
	if got := strings.TrimPrefix(liveChromeUA, "Mozilla/"); got != liveChromeAppVersion {
		t.Fatalf("appVersion is not the UA minus \"Mozilla/\":\n got %s\nwant %s",
			liveChromeAppVersion, got)
	}
	version := fmt.Sprint(liveChromeMajorVersion)
	for _, brand := range liveChromeBrands() {
		if strings.HasPrefix(brand["brand"], "Not") { // greased brand: own version (156: "Not:A-Brand" 8)
			continue
		}
		if brand["version"] != version {
			t.Fatalf("brand %q reports version %q, want %q",
				brand["brand"], brand["version"], version)
		}
	}
	// A real Chrome brand list names "Google Chrome"; Chrome for Testing does
	// not, and its absence is itself a bot tell.
	named := false
	for _, brand := range liveChromeBrands() {
		if brand["brand"] == "Google Chrome" {
			named = true
		}
	}
	if !named {
		t.Fatal("brands must include \"Google Chrome\"")
	}
	hints := liveChromeClientHints()
	if !strings.Contains(hints["sec-ch-ua"], `"Google Chrome";v="`+version+`"`) {
		t.Fatalf("sec-ch-ua disagrees with the UA version: %s", hints["sec-ch-ua"])
	}
}

// No source file may carry its own Chrome UA literal. Generated capture data
// records the browser that was measured, and liveuseragent.go is the single
// declaration, so both are exempt; everything else must reference the constant.
func TestNoSourceFileDeclaresItsOwnChromeUserAgent(t *testing.T) {
	exempt := map[string]bool{
		"liveuseragent.go":         true, // the declaration itself
		"liveuseragent_test.go":    true,
		"livechromedata.go":        true, // generated: records the measured browser
		"livechromeprotodata.go":   true, // generated
		"liveglobalenumdata.go":    true, // comment documents the wrong browser
		"livechromereal.go":        true, // comment documents the wrong browser
		"live904globalsdata.go":    true, // generated from Node
		"live904cleanrealmdata.go": true, // generated from Node
	}
	literal := regexp.MustCompile(`"[^"]*Chrome/\d+\.0\.0\.0[^"]*"`)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || filepath.Ext(name) != ".go" || exempt[name] {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(source), "\n") {
			trimmed := strings.TrimSpace(line)
			// A comment may quote a UA while explaining one.
			if strings.HasPrefix(trimmed, "//") {
				continue
			}
			if match := literal.FindString(line); match != "" {
				t.Errorf("%s declares its own Chrome UA literal %s; use liveChromeUA",
					name, match)
			}
		}
	}
}
