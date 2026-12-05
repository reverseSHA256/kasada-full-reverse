package main

import "testing"

// The 904 program runs a jailbreak/sandbox sweep that constructs
// File objects from absolute paths and reads the name back, to see whether the
// environment rewrites path separators:
//
//	new File([], "/db/MobileIdentityData/Version.plist", {type:"text/plain"})
//
// The fixture used to replace "/" with ":" in the name, commented as "the File
// constructor replaces path separators in the file name". That is NOT what
// Chrome does. Measured directly in Chrome 152 — the same headless Chrome whose
// /tl the live host accepted — every one of these comes back unchanged:
//
//	"/db/MobileIdentityData/Version.plist" -> "/db/MobileIdentityData/Version.plist"
//	"etc/hosts" -> "etc/hosts"   "/dev/disk0" -> "/dev/disk0"
//	"a/b" -> "a/b"   "/" -> "/"   "a//b" -> "a//b"
//
// and a DataTransfer round trip preserves it too ("/x/y" -> "/x/y"). Feeding
// colons where Chrome gives slashes fabricated the answer to a sandbox probe,
// so the rewrite is gone and this test pins it.

func TestLiveFileNameKeepsPathSeparatorsAsChromeDoes(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/db/MobileIdentityData/Version.plist", "/db/MobileIdentityData/Version.plist"},
		{"etc/hosts", "etc/hosts"},
		{"/dev/disk0", "/dev/disk0"},
		{"a/b", "a/b"},
		{"no-slash", "no-slash"},
		{"/", "/"},
		{"a//b", "a//b"},
		{"", ""},
	} {
		if got := liveFileName(c.in); got != c.want {
			t.Errorf("liveFileName(%q) = %q, want %q (measured in Chrome 152)", c.in, got, c.want)
		}
	}
}
