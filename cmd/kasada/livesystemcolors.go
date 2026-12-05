package main

import (
	"sort"
	"strconv"
)

// Measured system-color resolutions.
//
// The CSS system-color census sets an element's color to each system-color
// keyword and reads the computed color back. Our getComputedStyle returned ""
// for all 72, making the single largest /tl row (2615 chars) empty. These are
// the values real Chrome 155 resolves, ON THE LIVE ORIGIN and in the CURRENT
// (dark) appearance, which is the mode the reference /tl body was captured in
// (evidence/2026-10-21/syscolors/, 72/72 match). They are appearance-dependent
// and were RE-MEASURED after the system went to dark mode, exactly like the
// screen and media tables.
var liveSystemColors = map[string]string{
	"ActiveBorder":                     "rgb(0, 0, 0)",
	"ActiveCaption":                    "rgb(255, 255, 255)",
	"AppWorkspace":                     "rgb(255, 255, 255)",
	"Background":                       "rgb(255, 255, 255)",
	"ButtonFace":                       "rgb(239, 239, 239)",
	"ButtonHighlight":                  "rgb(239, 239, 239)",
	"ButtonShadow":                     "rgb(239, 239, 239)",
	"ButtonText":                       "rgb(0, 0, 0)",
	"CaptionText":                      "rgb(0, 0, 0)",
	"GrayText":                         "rgb(128, 128, 128)",
	"Highlight":                        "rgba(128, 188, 254, 0.6)",
	"HighlightText":                    "rgb(0, 0, 0)",
	"InactiveBorder":                   "rgb(0, 0, 0)",
	"InactiveCaption":                  "rgb(255, 255, 255)",
	"InactiveCaptionText":              "rgb(128, 128, 128)",
	"InfoBackground":                   "rgb(255, 255, 255)",
	"InfoText":                         "rgb(0, 0, 0)",
	"Menu":                             "rgb(255, 255, 255)",
	"MenuText":                         "rgb(0, 0, 0)",
	"Scrollbar":                        "rgb(255, 255, 255)",
	"ThreeDDarkShadow":                 "rgb(0, 0, 0)",
	"ThreeDFace":                       "rgb(239, 239, 239)",
	"ThreeDHighlight":                  "rgb(0, 0, 0)",
	"ThreeDLightShadow":                "rgb(0, 0, 0)",
	"ThreeDShadow":                     "rgb(0, 0, 0)",
	"Window":                           "rgb(255, 255, 255)",
	"WindowFrame":                      "rgb(0, 0, 0)",
	"WindowText":                       "rgb(0, 0, 0)",
	"FakeColor":                        "rgb(0, 0, 0)",
	"-moz-ButtonDefault":               "rgb(0, 0, 0)",
	"-moz-ButtonHoverFace":             "rgb(0, 0, 0)",
	"-moz-ButtonHoverText":             "rgb(0, 0, 0)",
	"-moz-CellHighlight":               "rgb(0, 0, 0)",
	"-moz-CellHighlightText":           "rgb(0, 0, 0)",
	"-moz-Combobox":                    "rgb(0, 0, 0)",
	"-moz-ComboboxText":                "rgb(0, 0, 0)",
	"-moz-Dialog":                      "rgb(0, 0, 0)",
	"-moz-DialogText":                  "rgb(0, 0, 0)",
	"-moz-dragtargetzone":              "rgb(0, 0, 0)",
	"-moz-EvenTreeRow":                 "rgb(0, 0, 0)",
	"-moz-Field":                       "rgb(0, 0, 0)",
	"-moz-FieldText":                   "rgb(0, 0, 0)",
	"-moz-html-CellHighlight":          "rgb(0, 0, 0)",
	"-moz-html-CellHighlightText":      "rgb(0, 0, 0)",
	"-moz-mac-accentdarkestshadow":     "rgb(0, 0, 0)",
	"-moz-mac-accentdarkshadow":        "rgb(0, 0, 0)",
	"-moz-mac-accentface":              "rgb(0, 0, 0)",
	"-moz-mac-accentlightesthighlight": "rgb(0, 0, 0)",
	"-moz-mac-accentlightshadow":       "rgb(0, 0, 0)",
	"-moz-mac-accentregularhighlight":  "rgb(0, 0, 0)",
	"-moz-mac-accentregularshadow":     "rgb(0, 0, 0)",
	"-moz-mac-chrome-active":           "rgb(0, 0, 0)",
	"-moz-mac-chrome-inactive":         "rgb(0, 0, 0)",
	"-moz-mac-focusring":               "rgb(0, 0, 0)",
	"-moz-mac-menuselect":              "rgb(0, 0, 0)",
	"-moz-mac-menushadow":              "rgb(0, 0, 0)",
	"-moz-mac-menutextselect":          "rgb(0, 0, 0)",
	"-moz-MenuHover":                   "rgb(0, 0, 0)",
	"-moz-MenuHoverText":               "rgb(0, 0, 0)",
	"-moz-MenuBarText":                 "rgb(0, 0, 0)",
	"-moz-MenuBarHoverText":            "rgb(0, 0, 0)",
	"-moz-nativehyperlinktext":         "rgb(0, 0, 0)",
	"-moz-OddTreeRow":                  "rgb(0, 0, 0)",
	"-moz-win-communicationstext":      "rgb(0, 0, 0)",
	"-moz-win-mediatext":               "rgb(0, 0, 0)",
	"-moz-win-accentcolor":             "rgb(0, 0, 0)",
	"-moz-win-accentcolortext":         "rgb(0, 0, 0)",
	"-moz-activehyperlinktext":         "rgb(0, 0, 0)",
	"-moz-default-background-color":    "rgb(0, 0, 0)",
	"-moz-default-color":               "rgb(0, 0, 0)",
	"-moz-hyperlinktext":               "rgb(0, 0, 0)",
	"-moz-visitedhyperlinktext":        "rgb(0, 0, 0)",
}

// liveSystemColorsJS renders the table as a JS object literal, so the Node twin
// resolves the same colours as the Go realm.
func liveSystemColorsJS() string {
	names := make([]string, 0, len(liveSystemColors))
	for name := range liveSystemColors {
		names = append(names, name)
	}
	sort.Strings(names)
	out := "{"
	for i, name := range names {
		if i > 0 {
			out += ","
		}
		out += strconv.Quote(name) + ":" + strconv.Quote(liveSystemColors[name])
	}
	return out + "}"
}
