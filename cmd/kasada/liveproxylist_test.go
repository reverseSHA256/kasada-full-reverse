package main

import "testing"

// The user's supplied list format, and the wrap the instruction asks for:
// sessions count 1..9999 and then start again from 1.
func TestLiveProxyRotationWrapsAt9999(t *testing.T) {
	rotation := &liveProxyRotation{entries: []string{"http://u:p@h:1?s={session}"}}
	rotation.session = liveProxySessionWrap - 1
	if _, session := rotation.take(); session != liveProxySessionWrap {
		t.Fatalf("session = %d, want %d", session, liveProxySessionWrap)
	}
	proxy, session := rotation.take()
	if session != 1 {
		t.Fatalf("session after wrap = %d, want 1", session)
	}
	if proxy != "http://u:p@h:1?s=1" {
		t.Fatalf("placeholder not substituted: %q", proxy)
	}
}

func TestLiveProxyRotationRoundRobins(t *testing.T) {
	rotation := &liveProxyRotation{entries: []string{"a", "b", "c"}}
	var got []string
	for i := 0; i < 4; i++ {
		proxy, _ := rotation.take()
		got = append(got, proxy)
	}
	for i, want := range []string{"a", "b", "c", "a"} {
		if got[i] != want {
			t.Fatalf("entry %d = %q, want %q", i, got[i], want)
		}
	}
}

func TestLiveParseProxyLineEscapesCredentials(t *testing.T) {
	proxy, err := liveParseProxyLine("gw.example.com:10000:user@name:pa:ss")
	if err == nil {
		t.Fatalf("a 5-field line must not be guessed at, got %q", proxy)
	}
	proxy, err = liveParseProxyLine("gw.example.com:10000:abc1234:def5678")
	if err != nil {
		t.Fatal(err)
	}
	if proxy != "http://abc1234:def5678@gw.example.com:10000" {
		t.Fatalf("proxy = %q", proxy)
	}
}

// The user's 2026-10-30 list is written the other way round, as
// `user:pass@host:port` (a common provider copy format), so the parser takes
// that shape too and still escapes the credentials.
func TestLiveParseProxyLineAcceptsCredentialsFirst(t *testing.T) {
	proxy, err := liveParseProxyLine("1a2b3c4d:5e6f7a8b@gw.example.net:10001")
	if err != nil {
		t.Fatal(err)
	}
	if proxy != "http://1a2b3c4d:5e6f7a8b@gw.example.net:10001" {
		t.Fatalf("proxy = %q", proxy)
	}
	if _, err = liveParseProxyLine("user:pa:ss@gw.example.com:10000"); err == nil {
		t.Fatal("a credentials half with two colons must not be guessed at")
	}
	if _, err = liveParseProxyLine("user:pass@gw.example.com"); err == nil {
		t.Fatal("a line with no port must not be accepted")
	}
}
