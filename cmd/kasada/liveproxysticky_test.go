package main

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// A sticky proxy line, 2026-10-30. time-20s rotated the exit IP at ~18 s
// and ~42 s on one session, inside a single solve (p50 16 s proxyless, 84 s
// seen proxied), so /fp and /tl could leave from different IPs.
const liveStickyColdproxy = "http://exampleuser-session-150445-time-20s:secret@gw.example.com:33294"

func liveStickyUser(t *testing.T, proxy string) (string, string) {
	t.Helper()
	parsed, err := url.Parse(proxy)
	if err != nil {
		t.Fatalf("%q does not parse: %v", proxy, err)
	}
	pass, _ := parsed.User.Password()
	return parsed.User.Username(), pass
}

func TestProxyPerSolveRaisesShortStickyWindow(t *testing.T) {
	t.Setenv("LIVE_PROXY_STICKY", "")
	user, pass := liveStickyUser(t, liveProxyPerSolve(liveStickyColdproxy))
	if !strings.HasSuffix(user, "-time-5m") {
		t.Fatalf("user = %q, want the window raised to time-5m", user)
	}
	if pass != "secret" {
		t.Fatalf("password = %q", pass)
	}
}

func TestProxyPerSolveKeepsLongerWindow(t *testing.T) {
	t.Setenv("LIVE_PROXY_STICKY", "")
	user, _ := liveStickyUser(t, liveProxyPerSolve("http://u-session-1-time-10m:p@h:1"))
	if !strings.HasSuffix(user, "-time-10m") {
		t.Fatalf("user = %q, a window longer than a solve must stay", user)
	}
	user, _ = liveStickyUser(t, liveProxyPerSolve("http://u-session-1-time-2h:p@h:1"))
	if !strings.HasSuffix(user, "-time-2h") {
		t.Fatalf("user = %q", user)
	}
}

func TestProxyPerSolveStickyOverride(t *testing.T) {
	t.Setenv("LIVE_PROXY_STICKY", "15m")
	user, _ := liveStickyUser(t, liveProxyPerSolve(liveStickyColdproxy))
	if !strings.HasSuffix(user, "-time-15m") {
		t.Fatalf("user = %q, want time-15m", user)
	}
}

// Every solve must get its own session, so its own exit.
func TestProxyPerSolveNewSessionEveryCall(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		user, _ := liveStickyUser(t, liveProxyPerSolve(liveStickyColdproxy))
		if strings.Contains(user, "session-150445-") {
			t.Fatalf("user = %q kept the configured session", user)
		}
		if seen[user] {
			t.Fatalf("session repeated: %q", user)
		}
		seen[user] = true
	}
	// The {session} placeholder form is stamped the same way.
	a := liveProxyPerSolve("http://u-session-{session}-time-20s:p@h:1")
	b := liveProxyPerSolve("http://u-session-{session}-time-20s:p@h:1")
	if a == b || strings.Contains(a, "{session}") {
		t.Fatalf("placeholder not stamped uniquely: %q %q", a, b)
	}
}

// A provider that takes no session or time field is left exactly as given.
func TestProxyPerSolveLeavesPlainProxyAlone(t *testing.T) {
	for _, proxy := range []string{"http://user:pass@h:1", "http://h:1", "http://user-country-nl:pass@h:1"} {
		if got := liveProxyPerSolve(proxy); got != proxy {
			t.Fatalf("%q became %q", proxy, got)
		}
	}
}

// A password with URL metacharacters must survive the rewrite.
func TestProxyPerSolveKeepsEscapedPassword(t *testing.T) {
	proxy := "http://" + url.UserPassword("u-session-9-time-1s", "p@ss:w/rd#").String() + "@h:1"
	user, pass := liveStickyUser(t, liveProxyPerSolve(proxy))
	if pass != "p@ss:w/rd#" {
		t.Fatalf("password = %q", pass)
	}
	if !strings.HasSuffix(user, "-time-5m") {
		t.Fatalf("user = %q", user)
	}
}

func TestProxyStickyWindowCoversSolveDeadline(t *testing.T) {
	t.Setenv("LIVE_PROXY_STICKY", "")
	if liveProxyStickyWindow() < liveSolveDeadline {
		t.Fatalf("window %v is shorter than the solve deadline %v", liveProxyStickyWindow(), liveSolveDeadline)
	}
	// An override shorter than a solve would bring the mid-solve rotation back.
	t.Setenv("LIVE_PROXY_STICKY", "20s")
	if liveProxyStickyWindow() < liveSolveDeadline {
		t.Fatal("a sticky window shorter than the solve deadline must not be accepted")
	}
	t.Setenv("LIVE_PROXY_STICKY", "1h")
	if liveProxyStickyWindow() != time.Hour {
		t.Fatal("a longer override must apply")
	}
}

// The list path stamps its 1..9999 counter into session-<digits> lines that
// carry no placeholder, and raises their window too.
func TestProxyListLineGetsSessionAndWindow(t *testing.T) {
	rotation := &liveProxyRotation{entries: []string{"http://u-session-150445-time-20s:p@h:1"}}
	first, _ := rotation.take()
	second, _ := rotation.take()
	if first == second {
		t.Fatalf("list entry reused its session: %q", first)
	}
	user, _ := liveStickyUser(t, first)
	if user != "u-session-1-time-5m" {
		t.Fatalf("user = %q, want u-session-1-time-5m", user)
	}
}

// A `sess-<id>` user name (vaultproxies) gets a fresh id per solve too.
func TestProxyRewriteSessField(t *testing.T) {
	got := liveProxyRewrite("http://abc-sess-0wxdthb8-life-180:pw@gate.example:80", "42")
	if got != "http://abc-sess-42-life-180:pw@gate.example:80" {
		t.Fatalf("got %q", got)
	}
}
