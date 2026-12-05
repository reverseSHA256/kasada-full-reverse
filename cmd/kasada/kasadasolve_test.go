package main

import "testing"

// The requested interface is config in, four headers out:
//
//	{"type":"kasada","url":"https://passport.twitch.tv","user_agent":ua,
//	 "ua_version":145,
//	 "kasada_config":{"p_js_path":"/<uuid>/<uuid>/p.js",
//	                  "fp_host":"passport.twitch.tv","tl_host":"gql.twitch.tv"}}
//
//	-> {"x-kpsdk-ct":...,"x-kpsdk-cd":"{...}","x-kpsdk-v":"j-1.2.xxx","x-kpsdk-h":...}
//
// fp_host and tl_host are genuinely different hosts in that config, and the
// same User-Agent must be used on every request in the chain, so these are
// pinned by tests rather than left to the request-building code.

func TestKasadaClientHintsFollowTheConfiguredUAVersion(t *testing.T) {
	// "ua should be same everywhere": the brand version in sec-ch-ua has to
	// agree with ua_version, or the hints contradict the User-Agent.
	hints := kasadaClientHints(145)
	if hints["sec-ch-ua"] == "" {
		t.Fatal("sec-ch-ua must be set")
	}
	// The brand list is the one REA captured from real Chrome 155's own
	// `POST /tl`. This test previously required `"Not?A_Brand"` and did not
	// require a "Google Chrome" brand at all, which encoded the defect: a
	// brand list with no "Google Chrome" entry is Chrome FOR TESTING's
	// signature, and `Not?A_Brand` is not how Chrome 155 spells the greased
	// brand. It rightly failed when the value was corrected.
	for _, want := range []string{
		// Chromium's shuffle rule (greasebrands.go) at seed 145.
		`"Google Chrome";v="145"`, `"Chromium";v="145"`, `"Not:A-Brand";v="99"`,
	} {
		if !contains(hints["sec-ch-ua"], want) {
			t.Errorf("sec-ch-ua %q is missing %q", hints["sec-ch-ua"], want)
		}
	}
	// The greased brand's version is fixed at 24 and must NOT track the UA.
	if contains(hints["sec-ch-ua"], `"Not:A-Brand";v="145"`) {
		t.Error("the greased brand's version must not follow ua_version")
	}
	if hints["sec-ch-ua-mobile"] != "?0" {
		t.Errorf("sec-ch-ua-mobile = %q, want ?0", hints["sec-ch-ua-mobile"])
	}
	if hints["sec-ch-ua-platform"] == "" {
		t.Error("sec-ch-ua-platform must be set")
	}
	// A different version must actually change the hint.
	if kasadaClientHints(152)["sec-ch-ua"] == hints["sec-ch-ua"] {
		t.Error("sec-ch-ua must track ua_version")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

// The published interface validates ua_version to 80..300 and accepts an
// optional cd_constant, "CD proof-of-work constant when the site requires one".
// That maps onto the ykj term already in the ported proof-of-work seed
// (CLAUDE.md 6.1: exn + ", " + difference + ", " + FULL_ID, then optionally
// ", " + ykj), so the two names must resolve to one value rather than quietly
// diverging.
