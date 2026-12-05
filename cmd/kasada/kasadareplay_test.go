package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKasadaReplayUsesCapturedDocumentURL(t *testing.T) {
	dir := t.TempDir()
	root := "https://sso.secureserver.net"
	page := root + "/test-deployment/test-path/fp?x-kpsdk-v=test-build"
	if err := os.WriteFile(filepath.Join(dir, "solve.json"), []byte(`{"steps":[{"name":"fp","method":"GET","URL":"`+page+`"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	got, source, err := kasadaReplayDocumentURL(dir, root)
	if err != nil || got != page || source != "captured fp GET" {
		t.Fatalf("document=%q source=%q err=%v", got, source, err)
	}
	if _, _, err = kasadaReplayDocumentURL(dir, "https://different.example"); err == nil {
		t.Fatal("mismatched origins accepted")
	}
	if err = os.WriteFile(filepath.Join(dir, "solve.json"), []byte(`{"steps":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = kasadaReplayDocumentURL(dir, root); err == nil {
		t.Fatal("silently substituted root for an acquisition missing fp URL")
	}
	if err = os.Remove(filepath.Join(dir, "solve.json")); err != nil {
		t.Fatal(err)
	}
	got, _, err = kasadaReplayDocumentURL(dir, page)
	if err != nil || got != page {
		t.Fatal("explicit standalone reference URL was not preserved")
	}
}
