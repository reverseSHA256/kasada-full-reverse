package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Reference: installed headed Google Chrome 155, webdriver:false, SSO origin.
// Read only the non-session extmap projection; ICE credentials and the DTLS
// fingerprint in the private capture are never transferred to the fixture.
func TestRTCOfferExtmapsMatchRealChrome(t *testing.T) {
	path := filepath.Join("..", "..", "evidence", "2026-10-21", "sso-reload", "measure-rtc", "rtcoffer.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("private real-Chrome reference capture is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Result struct {
			Webdriver bool     `json:"webdriver"`
			UserAgent string   `json:"userAgent"`
			SDP       string   `json:"sdp"`
			Matches   []string `json:"extmapMatches"`
			Sorted    []string `json:"extmapSorted"`
		} `json:"result"`
	}
	if err = json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	want := capture.Result
	if want.Webdriver || !strings.Contains(want.UserAgent, "Chrome/155.") || len(want.Matches) != 15 || len(want.Sorted) != 12 {
		t.Fatal("unexpected reference context or incomplete extmap measurement")
	}
	re := regexp.MustCompile(`extmap:\d+ [^\n|\r]+`)
	got := re.FindAllString(liveRTCOfferSDP(), -1)
	if !reflect.DeepEqual(got, want.Matches) {
		t.Fatalf("extmap order/content differs: got %d lines, want %d", len(got), len(want.Matches))
	}
	unique := map[string]bool{}
	for _, line := range got {
		unique[line] = true
	}
	sorted := make([]string, 0, len(unique))
	for line := range unique {
		sorted = append(sorted, line)
	}
	sort.Strings(sorted)
	if !reflect.DeepEqual(sorted, want.Sorted) {
		t.Fatal("collector's sorted unique extmap projection differs")
	}
	sections := func(sdp string) map[string][]string {
		out := map[string][]string{}
		section := "session"
		for _, line := range strings.Split(sdp, "\r\n") {
			if strings.HasPrefix(line, "m=") {
				section = strings.Fields(strings.TrimPrefix(line, "m="))[0]
			}
			if strings.HasPrefix(line, "a=extmap:") {
				out[section] = append(out[section], line)
			}
		}
		return out
	}
	if !reflect.DeepEqual(sections(liveRTCOfferSDP()), sections(want.SDP)) {
		t.Fatal("extension lines are not in their measured media sections")
	}
}
