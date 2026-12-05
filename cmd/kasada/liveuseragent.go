package main

// THE user agent. One declaration, used everywhere.
//
// This exists because the project had drifted to three different ones at once:
// `livehstates.go` sent Chrome/145, `liverefetch.go` and `livetlbodysweep.go`
// sent Chrome/152, while the realm fixture and navigator reported Chrome/155.
// Kasada fingerprints the user agent together with the headers it issues, and
// the vendor documentation is explicit that the UA submitted on the solve must
// be the UA forwarded to the protected origin. Three UAs in one toolchain means
// at least two of its legs were lying about what browser they were.
//
// The value is the one the REAL Google Chrome application on this machine
// reports — measured, not chosen: Chrome 155.0.8059.85 serves
// `Chrome/156.0.0.0` in its UA (Chrome reports only the major version, with the
// rest zeroed, and has done since Chrome 110's UA reduction).
//
// User instruction, 2026-10-20: "keep in mind latest ua only what real chrome
// use. 155 and everywhere same ua only."
//
// Anything that needs a UA takes it from here. A caller that accepts a UA from
// a config (kasada-solve does) still overrides this, because the caller's whole
// chain must then use that one value — the rule is one UA per chain, not this
// constant specifically.
// Real Chrome on this Mac auto-updated to 156.0.8078.48 (no-CDP oracle,
// evidence/2026-10-27/ua156, 2026-10-27); 156 also reorders the brands.
// Then to 157.0.8103.51: its own NetLog (config/devices/mac-chrome, 2026-11-16, no
// CDP) sends Chrome/157 and sec-ch-ua "Not-A.Brand" 99, "Google Chrome" 157,
// "Chromium" 157 — the order changed again (remaining.md §11.108c).
// 2026-11-22: moved to 158 (stable 158.0.8127.37, Chrome Releases 2026-11-17),
// user: "update all ua to latest". Brands from secCHUA, not measured on 158.
// 2026-12-04: moved to 159 (stable 159.0.8154.59, versionhistory API 2026-12-02),
// user: "update all ua useragents to latest". Not measured on 159.
const liveChromeMajorVersion = 159

// liveChromeUA is the full user-agent string.
const liveChromeUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

// liveChromeAppVersion is navigator.appVersion: the UA with the leading
// "Mozilla/" removed, which is how Chrome derives it.
const liveChromeAppVersion = "5.0 (Macintosh; Intel Mac OS X 10_15_7) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"

// liveChromeBrands is navigator.userAgentData.brands as the REAL application
// reports it. The MCP's Chrome for Testing reports "Not?A_Brand 24, Chromium
// 152" with NO "Google Chrome" entry at all, which is a bot tell in itself;
// real Chrome 155 reports the three below.
func liveChromeBrands() []map[string]string {
	out := []map[string]string{}
	for _, b := range greasedBrands(liveChromeMajorVersion, "Google Chrome") {
		out = append(out, map[string]string{"brand": b[0], "version": b[1]})
	}
	return out
}

// liveChromeClientHints are the sec-ch-ua request headers that must agree with
// the UA above. A mismatch between them is trivially detectable.
//
// The VALUE is the one REA captured from the real `POST /tl` request made by
// real Chrome 155:
//
//	sec-ch-ua: "Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"
//	sec-ch-ua-mobile: ?0
//	sec-ch-ua-platform: "macOS"
//
// Our solver was sending `"Not?A_Brand";v="24", "Chromium";v="145"` — three
// defects in one header: no "Google Chrome" brand at all (which is the Chrome
// FOR TESTING signature, not Chrome's), the wrong brand spelling
// (`Not?A_Brand` for `Not(A:Brand`), and the wrong version.
func liveChromeClientHints() map[string]string {
	return map[string]string{
		"sec-ch-ua":          secCHUA(liveChromeMajorVersion, "Google Chrome"),
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"macOS"`,
	}
}

// Language, one declaration, because the HTTP header and the JS view have to
// agree and they did not.
//
// MEASURED on real Chrome 155: `navigator.language` is "en-GB",
// `navigator.languages` is ["en-GB","en-US","en"], and the `Accept-Language`
// header REA captured on the real `POST /tl` is
// `en-GB,en-US;q=0.9,en;q=0.8` — which is exactly that list with the standard
// q-values.
//
// Before this, the realm fixture reported `language: "en-US"` and
// `languages: ["en-US","en"]` while every HTTP leg sent
// `Accept-Language: en-GB,en;q=0.9`. So the JS view and the header disagreed
// with each other AND both disagreed with the browser. The SDK reads
// navigator.languages directly (its `snp` check reports it), and the server
// sees the header, so the two have to match.
const (
	liveChromeLanguage       = "en-GB"
	liveChromeAcceptLanguage = "en-GB,en-US;q=0.9,en;q=0.8"
)

// liveChromeLanguages is navigator.languages.
func liveChromeLanguages() []any { return []any{"en-GB", "en-US", "en"} }

// The second pool device: Android Chrome. MEASURED on the user's own phone
// (Nothing Phone 2a, Chrome 156.0.8078.81; UA moved to 158.0.8127.42 on 2026-11-22, 159.0.8154.58 on 2026-12-04) through -mode phone-capture and its
// NetLog, no CDP (remaining.md §11.92). Chrome on Android reduces the UA to
// "Android 10; K" whatever the real OS and model are.
const liveAndroidUA = "Mozilla/5.0 (Linux; Android 10; K) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"

const liveAndroidAppVersion = "5.0 (Linux; Android 10; K) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"

// liveAndroidAcceptLanguage is the header the phone sent on every Kasada leg
// of the visit whose /tl body is the row reference (NetLog, kasada-legs.txt);
// it is navigator.languages [en-IN, en-GB, en-US, en] with the standard
// q-values. (An incognito visit sent the reduced "en-IN,en-US;q=0.9,en;q=0.8".)
const liveAndroidAcceptLanguage = "en-IN,en-GB;q=0.9,en-US;q=0.8,en;q=0.7"

// liveAndroidClientHints is what the phone sent on every Kasada leg.
func liveAndroidClientHints() map[string]string {
	return map[string]string{
		"sec-ch-ua":          secCHUA(159, "Google Chrome"),
		"sec-ch-ua-mobile":   "?1",
		"sec-ch-ua-platform": `"Android"`,
	}
}

// liveUA is the user agent of the session this process runs.
func liveUA() string { return liveCurrentSession.device().UA }

// The third pool device: Microsoft Edge on Windows. MEASURED on the user's
// Windows 11 PC (Edge 157.0.4341.46; UA moved to 158.0.4370.33 on 2026-11-22, 158.0.4370.61 on 2026-12-04; Edge 159 not stable yet) through -mode phone-capture and Edge's
// own net-export log, no CDP (remaining.md §11.93).
const liveEdgeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"

const liveEdgeAppVersion = "5.0 (Windows NT 10.0; Win64; x64) " +
	"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"

// liveEdgeAcceptLanguage is what Edge sent on every Kasada leg (kasada-legs.txt).
const liveEdgeAcceptLanguage = "en-US,en;q=0.9"

// liveEdgeNavigationAccept is Edge's Accept on the /fp iframe navigation: the
// Mac Chrome list without image/jxl.
const liveEdgeNavigationAccept = "text/html,application/xhtml+xml,application/xml;q=0.9," +
	"image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"

// liveEdgeClientHints is what Edge sent on every Kasada leg.
func liveEdgeClientHints() map[string]string {
	return map[string]string{
		"sec-ch-ua":          secCHUA(158, "Microsoft Edge"),
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"Windows"`,
	}
}
