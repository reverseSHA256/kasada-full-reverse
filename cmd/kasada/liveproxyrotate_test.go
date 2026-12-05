package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A pooled client used to keep the proxy it was built with for its whole life,
// so a pool of N clients sent every solve of the run through the same N exits
// and Kasada rate-limited each of them (2026-10-30: at 48 threads 52 of 59
// failures were /fp refusing to issue a challenge). §11.78's rule is a fresh
// exit ACROSS solves, so a reused client takes the next proxy per solve.
func TestLiveBrowserClientRotatesProxyPerSolve(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "proxies.txt")
	if err := os.WriteFile(list, []byte(
		"u:p@gw.example.com:10001\nu:p@gw.example.com:10002\nu:p@gw.example.com:10003\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LIVE_PROXY_LIST", list)
	liveProxyListReset()
	client, err := newLiveBrowserClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	first := client.Proxy()
	if first == "" {
		t.Fatal("a client built with LIVE_PROXY_LIST must carry a proxy")
	}
	seen := map[string]bool{first: true}
	for i := 0; i < 2; i++ {
		if err = client.RotateProxy(); err != nil {
			t.Fatal(err)
		}
		got := client.Proxy()
		if got == "" {
			t.Fatal("rotation must leave a proxy set")
		}
		if seen[got] {
			t.Fatalf("rotation %d reused %q; seen %v", i, got, seen)
		}
		seen[got] = true
	}
	if len(seen) != 3 {
		t.Fatalf("saw %d exits, want 3", len(seen))
	}
}

// Without a list there is nothing to rotate, and a client must never silently
// lose its single LIVE_PROXY (that would leak this machine's IP).
func TestLiveBrowserClientRotateKeepsSingleProxy(t *testing.T) {
	t.Setenv("LIVE_PROXY_LIST", "")
	t.Setenv("LIVE_PROXY", "http://u:p@gw.example.com:9000")
	liveProxyListReset()
	client, err := newLiveBrowserClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	before := client.Proxy()
	if err = client.RotateProxy(); err != nil {
		t.Fatal(err)
	}
	if client.Proxy() != before {
		t.Fatalf("proxy moved from %q to %q with no list", before, client.Proxy())
	}
}
