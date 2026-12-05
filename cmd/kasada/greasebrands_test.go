package main

import (
	"fmt"
	"strings"
	"testing"
)

// Chromium shuffles the brand list with seed = major version
// (components/embedder_support/user_agent_utils.cc). 155, 156 and 157 are
// measured on real browsers; 158 and 159 are what the same rule gives.
func TestGreasedBrandsMatchMeasuredChrome(t *testing.T) {
	cases := []struct {
		major int
		brand string
		want  string
	}{
		{155, "Google Chrome", `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"`},
		{156, "Google Chrome", `"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"`},
		{157, "Google Chrome", `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"`},
		{157, "Microsoft Edge", `"Not-A.Brand";v="99", "Microsoft Edge";v="157", "Chromium";v="157"`},
		{158, "Google Chrome", `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`},
		{158, "Microsoft Edge", `"Chromium";v="158", "Not.A/Brand";v="24", "Microsoft Edge";v="158"`},
		{159, "Google Chrome", `"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"`},
	}
	for _, c := range cases {
		if got := secCHUA(c.major, c.brand); got != c.want {
			t.Errorf("%d %s: got %s want %s", c.major, c.brand, got, c.want)
		}
	}
}

// Every pool device's header must equal the rule at its own major.
func TestPoolDeviceHintsFollowTheirMajor(t *testing.T) {
	for _, d := range liveDevicePool {
		h := kasadaClientHints(d.UAMajor)
		if d.Hints != nil {
			h = d.Hints()
		}
		brand := "Google Chrome"
		if d.Tag == "edge" {
			brand = "Microsoft Edge"
		}
		if got, want := h["sec-ch-ua"], secCHUA(d.UAMajor, brand); got != want {
			t.Errorf("%s: %s, want %s", d.Tag, got, want)
		}
		// 2026-12-04 latest stable: Chrome 159 (mac, Android); Edge stable is still 158.
		want := map[string]int{"mac": 159, "phone": 159, "edge": 158}[d.Tag]
		if d.UAMajor != want {
			t.Errorf("%s: major %d, want %d", d.Tag, d.UAMajor, want)
		}
		if !strings.Contains(d.UA, fmt.Sprintf("Chrome/%d.0.0.0", want)) {
			t.Errorf("%s: UA %q is not Chrome/%d", d.Tag, d.UA, want)
		}
	}
}
