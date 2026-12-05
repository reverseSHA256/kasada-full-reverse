package vm

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"
)

// Real Chrome 155 on twitch (NetLog, 2026-10-26) fetched this p.js and asked
// /fp for j-1.2.937.
func TestLivePJSVersionReadsTheBuild(t *testing.T) {
	raw, err := os.ReadFile("testdata/pjs-937-twitch.js.gz")
	if err != nil {
		t.Fatal(err)
	}
	r, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	src, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LivePJSVersion(string(src))
	if err != nil {
		t.Fatal(err)
	}
	if got != "j-1.2.937" {
		t.Fatalf("got %q, want j-1.2.937", got)
	}
}
