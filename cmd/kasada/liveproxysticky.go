package main

// One proxy exit per solve, held for the whole solve (user, 2026-10-30: "every
// solves take random secs ... proxys should be not changed in between"; chose
// "new IP every solve").
//
// Sticky-session gateways put the session and its window in the user name,
// e.g. coldproxy `<id>-session-150445-time-20s`. Measured on that line: the
// exit IP changed at ~18 s and ~42 s on ONE session, while a solve takes 6-16 s
// proxyless and up to 84 s through a gateway. ResetCookies drops connections
// each solve, so every leg opens a fresh CONNECT, and a fresh CONNECT after a
// rotation leaves from a new IP: /fp from one address, /tl from another, and
// the realm's zone (read from the trace at the start) describing the first.
//
// So, per solve:
//   - the session id is replaced with a fresh one (`session-<n>` or the
//     `{session}` placeholder), so every solve gets its own exit;
//   - the window (`time-<N>s|m|h`) is raised to at least liveProxyStickyWindow,
//     which is never shorter than the solve's own hard deadline. A solve that
//     outlives its deadline is cancelled anyway, so no solve can see the exit
//     move. A window already longer is kept.
// A user name with neither field is left exactly as given.

import (
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// liveSolveDeadline is kasada-solve's hard context deadline for the whole chain.
const liveSolveDeadline = 180 * time.Second

// liveProxyDefaultSticky covers liveSolveDeadline with margin and is a value the
// provider accepts (time-10m measured holding one IP; 5m is the same unit).
const liveProxyDefaultSticky = 5 * time.Minute

var (
	liveProxySessionField = regexp.MustCompile(`session-[0-9]+`)
	// vaultproxies spells it `sess-<id>` (with `life-<n>` as the window, left
	// as given). Measured 2026-11-15: three ids gave three exits.
	liveProxySessField = regexp.MustCompile(`\bsess-[A-Za-z0-9]+`)
	liveProxyTimeField = regexp.MustCompile(`time-([0-9]+)([smh])`)
)

// liveProxyStickyWindow is the minimum sticky window. LIVE_PROXY_STICKY=<dur>
// raises it; a value shorter than one solve is refused (it would bring the
// mid-solve rotation back) and the default is used instead.
func liveProxyStickyWindow() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("LIVE_PROXY_STICKY"))); err == nil && d >= liveSolveDeadline {
		return d
	}
	return liveProxyDefaultSticky
}

// liveProxyPerSolve gives one solve its own session and a window that outlives
// it. Every call returns a new session.
func liveProxyPerSolve(proxy string) string {
	return liveProxyRewrite(proxy, strconv.FormatUint(liveProxySession.Add(1)+liveProxySessionBase, 10))
}

// liveProxyRewrite stamps session into the `{session}` placeholder or the
// `session-<digits>` field, and raises the `time-` window.
func liveProxyRewrite(proxy, session string) string {
	stamped := strings.ReplaceAll(proxy, "{session}", session)
	parsed, err := url.Parse(stamped)
	if err != nil || parsed.User == nil {
		return stamped
	}
	name := parsed.User.Username()
	rewritten := liveProxySessionField.ReplaceAllLiteralString(name, "session-"+session)
	rewritten = liveProxySessField.ReplaceAllLiteralString(rewritten, "sess-"+session)
	rewritten = liveProxyTimeField.ReplaceAllStringFunc(rewritten, liveProxyRaiseWindow)
	if rewritten == name {
		return stamped
	}
	if pass, ok := parsed.User.Password(); ok {
		parsed.User = url.UserPassword(rewritten, pass)
	} else {
		parsed.User = url.User(rewritten)
	}
	return parsed.String()
}

// liveProxyRaiseWindow turns `time-20s` into `time-5m` and keeps `time-10m`.
func liveProxyRaiseWindow(field string) string {
	m := liveProxyTimeField.FindStringSubmatch(field)
	n, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[m[2]]
	window := liveProxyStickyWindow()
	if time.Duration(n)*unit >= window {
		return field
	}
	switch {
	case window%time.Hour == 0:
		return "time-" + strconv.Itoa(int(window/time.Hour)) + "h"
	case window%time.Minute == 0:
		return "time-" + strconv.Itoa(int(window/time.Minute)) + "m"
	}
	return "time-" + strconv.Itoa(int((window+time.Second-1)/time.Second)) + "s"
}

// liveProxySessionLabel is the session id a proxy URL carries, for solve.json.
// It holds no credential: the id is the value this process stamped.
func liveProxySessionLabel(proxy string) string {
	if parsed, err := url.Parse(proxy); err == nil && parsed.User != nil {
		if m := liveProxySessionField.FindString(parsed.User.Username()); m != "" {
			return strings.TrimPrefix(m, "session-")
		}
	}
	return ""
}
