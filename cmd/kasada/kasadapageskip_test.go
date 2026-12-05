package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A skipped page step must still carry its url: liveParentURLFromAcquisition
// reads it back on replay to rebuild document.referrer and
// location.ancestorOrigins, which are both scored rows (§11.71).
func TestSkippedPageStepKeepsURLForReplay(t *testing.T) {
	dir := t.TempDir()
	const pageURL = "https://www.twitch.tv/"
	steps := []map[string]any{{"name": "page", "url": pageURL, "skipped": true}}
	raw, err := json.Marshal(map[string]any{"steps": steps})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "solve.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if got := liveParentURLFromAcquisition(dir); got != pageURL {
		t.Fatalf("liveParentURLFromAcquisition = %q, want %q", got, pageURL)
	}
}
