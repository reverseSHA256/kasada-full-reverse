package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

const fakeFP = `<html><script>KPSDK.scriptStart=KPSDK.now();var x=1</script></html>`

// HTTP clients wrap base64 at 76 columns, drop padding or use the URL
// alphabet; all must decode to the same page.
func TestFPBodyB64LooseForms(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte(fakeFP))
	var wrapped strings.Builder
	for i := 0; i < len(std); i += 20 {
		wrapped.WriteString(std[i:min(i+20, len(std))])
		wrapped.WriteString("\r\n")
	}
	for name, enc := range map[string]string{
		"std":     std,
		"wrapped": wrapped.String(),
		"raw":     base64.RawStdEncoding.EncodeToString([]byte(fakeFP)),
		"url":     base64.URLEncoding.EncodeToString([]byte(fakeFP)),
		"rawurl":  base64.RawURLEncoding.EncodeToString([]byte(fakeFP)),
	} {
		c := cmSolveRequest{FPURL: "https://sso.example/fp", FPBodyB64: enc, TZ: "UTC"}
		req, err := c.toSolve(nil)
		if err != nil || req.FPBody != fakeFP {
			t.Fatalf("%s: err=%v body=%q", name, err, req.FPBody)
		}
	}
}

// A page passed on still gzip-compressed is unpacked.
func TestFPBodyGzipped(t *testing.T) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(fakeFP))
	zw.Close()
	c := cmSolveRequest{FPURL: "https://sso.example/fp", FPBodyB64: base64.StdEncoding.EncodeToString(b.Bytes()), TZ: "UTC"}
	req, err := c.toSolve(nil)
	if err != nil || req.FPBody != fakeFP {
		t.Fatalf("err=%v body=%q", err, req.FPBody)
	}
}

// A page with no Kasada challenge (refused /fp, block page) is named as
// such, with its size, before the VM runs.
func TestFPBodyNoChallengeExplained(t *testing.T) {
	for _, body := range []string{"", "<html>Access denied</html>"} {
		c := cmSolveRequest{FPURL: "https://sso.example/fp", FPBody: body, TZ: "UTC"}
		if body == "" {
			c.FPBodyB64 = "   "
		}
		_, err := c.toSolve(nil)
		if err == nil || !strings.Contains(err.Error(), "fpBody") {
			t.Fatalf("body %q: err=%v", body, err)
		}
	}
	c := cmSolveRequest{FPURL: "https://sso.example/fp", FPBody: "<html>Access denied</html>", TZ: "UTC"}
	_, err := c.toSolve(nil)
	if err == nil || !strings.Contains(err.Error(), "no Kasada challenge") || !strings.Contains(err.Error(), "26 bytes") {
		t.Fatalf("err=%v", err)
	}
}

// A page passed on still brotli-compressed is unpacked.
func TestFPBodyBrotli(t *testing.T) {
	var b bytes.Buffer
	bw := brotli.NewWriter(&b)
	bw.Write([]byte(fakeFP))
	bw.Close()
	c := cmSolveRequest{FPURL: "https://sso.example/fp", FPBodyB64: base64.StdEncoding.EncodeToString(b.Bytes()), TZ: "UTC"}
	req, err := c.toSolve(nil)
	if err != nil || req.FPBody != fakeFP {
		t.Fatalf("err=%v body=%q", err, req.FPBody)
	}
}
