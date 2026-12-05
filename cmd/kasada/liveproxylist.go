package main

// Proxy rotation for the live chain (user, 2026-10-28: a proxy list file, and
// "every proxys in it should work on new session after 9999 end it again start
// from 1 this goes on continue").
//
// LIVE_PROXY_LIST names a file of `host:port:user:pass` or `user:pass@host:port`
// lines (both formats the user supplied; blank lines and `#` comments skipped). Each new client
// takes the NEXT proxy in the list, round robin, and is given the NEXT session
// number, counted 1..9999 and then wrapping back to 1 forever.
//
// Where the session number goes is the provider's business, not ours, so it is
// substituted into a `{session}` placeholder wherever the line puts it. A line
// with no placeholder is used as-is, and the counter still advances, so the
// list rotates even when the provider takes no session token.

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

const liveProxySessionWrap = 9999

type liveProxyRotation struct {
	mu      sync.Mutex
	entries []string // each a full proxy URL, possibly containing {session}
	next    int      // round-robin cursor over entries
	session int      // 1..liveProxySessionWrap, wrapping
}

var liveProxyList struct {
	once     sync.Once
	rotation *liveProxyRotation
	err      error
}

// liveParseProxyLine accepts `host:port:user:pass`, `user:pass@host:port`,
// `host:port`, or an already formed URL. It returns a proxy URL with the credentials escaped, so a
// password containing URL metacharacters cannot corrupt the URL.
func liveParseProxyLine(line string) (string, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", fmt.Errorf("empty proxy line")
	}
	if strings.Contains(line, "://") {
		if _, err := url.Parse(line); err != nil {
			return "", fmt.Errorf("proxy %q is not a URL: %w", line, err)
		}
		return line, nil
	}
	// `user:pass@host:port` (the provider's own copy format, user 2026-10-30).
	// Split at the LAST @ so an @ inside the password cannot move the host.
	if at := strings.LastIndex(line, "@"); at >= 0 {
		creds, hostPort := line[:at], line[at+1:]
		cred := strings.Split(creds, ":")
		host := strings.Split(hostPort, ":")
		if len(cred) != 2 || len(host) != 2 || cred[0] == "" || host[0] == "" || host[1] == "" {
			return "", fmt.Errorf("proxy %q is not user:pass@host:port", line)
		}
		return "http://" + url.UserPassword(cred[0], cred[1]).String() + "@" + hostPort, nil
	}
	parts := strings.Split(line, ":")
	switch len(parts) {
	case 2:
		return "http://" + parts[0] + ":" + parts[1], nil
	case 4:
		host, port, user, pass := parts[0], parts[1], parts[2], parts[3]
		return "http://" + url.UserPassword(user, pass).String() + "@" + host + ":" + port, nil
	}
	return "", fmt.Errorf("proxy %q is not host:port[:user:pass] or user:pass@host:port", line)
}

func liveLoadProxyRotation(path string) (*liveProxyRotation, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rotation := &liveProxyRotation{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		proxy, err := liveParseProxyLine(line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		rotation.entries = append(rotation.entries, proxy)
	}
	if len(rotation.entries) == 0 {
		return nil, fmt.Errorf("%s names no proxies", path)
	}
	return rotation, nil
}

// take returns the next proxy and the session number stamped into it.
func (r *liveProxyRotation) take() (string, int) {
	r.mu.Lock()
	proxy := r.entries[r.next%len(r.entries)]
	r.next++
	r.session++
	if r.session > liveProxySessionWrap {
		r.session = 1
	}
	session := r.session
	r.mu.Unlock()
	// The counter goes into `{session}` or, for a line written with a literal
	// `session-<digits>`, into that field; the sticky window is raised to
	// outlive a solve (liveproxysticky.go).
	return liveProxyRewrite(proxy, strconv.Itoa(session)), session
}

// liveProxyListEntry is the proxy for a new client when LIVE_PROXY_LIST is set,
// or "" when it is not. A malformed list is a hard error rather than a silent
// fall back to a direct connection, which would leak this machine's IP.
func liveProxyListEntry() (string, error) {
	path := strings.TrimSpace(os.Getenv("LIVE_PROXY_LIST"))
	if path == "" {
		return "", nil
	}
	liveProxyList.once.Do(func() {
		liveProxyList.rotation, liveProxyList.err = liveLoadProxyRotation(path)
	})
	if liveProxyList.err != nil {
		return "", liveProxyList.err
	}
	proxy, _ := liveProxyList.rotation.take()
	return proxy, nil
}

// liveProxyListReset drops the memoized rotation so a test can point
// LIVE_PROXY_LIST at a different file in the same process.
func liveProxyListReset() {
	liveProxyList.once = sync.Once{}
	liveProxyList.rotation, liveProxyList.err = nil, nil
}
