package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Measured in installed headed real Chrome 155 on SSO. Audio and video agree
// on every captured argument. This includes exact punctuation and the numeric
// input whose WebIDL string conversion produces "1".
func TestCanPlayTypeMatchesRealChrome155(t *testing.T) {
	path := filepath.Join("..", "..", "evidence", "2026-10-21", "sso-reload", "measure-media", "canplaytype.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("private real-Chrome reference capture is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Result struct {
			UserAgent string                                   `json:"userAgent"`
			Webdriver bool                                     `json:"webdriver"`
			Answers   map[string]struct{ Audio, Video string } `json:"canPlayType"`
		} `json:"result"`
	}
	if err = json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	if capture.Result.Webdriver || !strings.Contains(capture.Result.UserAgent, "Chrome/155.") || len(capture.Result.Answers) != 25 {
		t.Fatal("unexpected Chrome context or incomplete measurement")
	}
	for query, answer := range capture.Result.Answers {
		if answer.Audio != answer.Video {
			t.Fatalf("audio/video differ for %q", query)
		}
		if query == "<number:1>" {
			query = "1"
		}
		if measured, ok := chromeCanPlayType[query]; !ok || measured != answer.Audio {
			t.Errorf("exact query %q: stored=%q, present=%t; Chrome=%q", query, measured, ok, answer.Audio)
		}
		if got := liveCanPlayTypeAnswer(query); got != answer.Audio {
			t.Errorf("canPlayType(%q)=%q, Chrome=%q", query, got, answer.Audio)
		}
	}
}

func TestMediaQueriesMatchRealChrome155(t *testing.T) {
	// RE-CAPTURED 2026-10-21 after the system appearance changed to dark mode.
	// The previous capture (sso-reload/measure-queries) is kept as evidence but
	// is no longer the reference: of its 107 queries exactly TWO differ, the
	// two prefers-color-scheme entries, and both of today's real-browser /tl
	// reference bodies contain the row ["dark"]. Pinning the table to a capture
	// taken in a different environment is what made this test fail when the
	// table was corrected — the test was right and the capture was stale.
	path := filepath.Join("..", "..", "evidence", "2026-10-21", "measure-queries", "matchmedia.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skip("private real-Chrome reference capture is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Result struct {
			UserAgent string          `json:"userAgent"`
			Webdriver bool            `json:"webdriver"`
			Answers   map[string]bool `json:"matchMedia"`
		} `json:"result"`
	}
	if err = json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	if capture.Result.Webdriver || !strings.Contains(capture.Result.UserAgent, "Chrome/155.") || len(capture.Result.Answers) != 107 {
		t.Fatal("unexpected Chrome context or incomplete measurement")
	}
	for query, want := range capture.Result.Answers {
		// Geometry answers continue to use the declared fixture geometry. The
		// reference viewport differs, so this test compares only discrete values.
		if _, handled := liveMediaRangeMatch(query); handled {
			continue
		}
		// Orientation is geometry too: that capture's viewport was a full
		// landscape window, while the fixture now declares the hidden 0x0 /fp
		// iframe, which the decrypted real /tl body shows as portrait (§11.71).
		if strings.HasPrefix(query, "(orientation:") {
			continue
		}
		got, measured := liveMediaMatchesFor(query)
		if !measured || got != want {
			t.Errorf("%s=%t (measured=%t), Chrome=%t", query, got, measured, want)
		}
	}
}
