package main

// Report the egress the live legs actually leave from.
//
// This exists because "use a proxy" is only a measurement if the run can state
// which IP the server saw. The endpoint is the SDK's own:
// https://cloudflare.com/cdn-cgi/trace is in the 904 string table verbatim and
// sits on the critical path to /tl (CLAUDE.md §1.1), so it is already part of
// the declared surface and it answers ip, loc, colo, tls and warp in one line
// each.
//
// Two runs are made when a proxy is configured — one direct, one proxied — so
// the pair proves the proxy actually changed the egress rather than being
// ignored. Addresses are recorded in private evidence only.
import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const liveProxyTraceURL = "https://cloudflare.com/cdn-cgi/trace"

// liveProxyTraceFields parses the endpoint's `key=value` lines.
func liveProxyTraceFields(body string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[key] = value
		}
	}
	return out
}

// liveProxyTrace fetches the trace endpoint over one transport.
func liveProxyTrace(ctx context.Context, transport *http.Transport, userAgent string) (map[string]string, error) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, liveProxyTraceURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept-Language", liveChromeAcceptLanguage)
	for k, v := range liveChromeClientHints() {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", liveProxyTraceURL, resp.Status)
	}
	fields := liveProxyTraceFields(string(body))
	fields["_status"] = fmt.Sprint(resp.StatusCode)
	fields["_proto"] = resp.Proto
	return fields, nil
}

// checkLiveProxy records the direct and proxied egress side by side.
func checkLiveProxy(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	proxy, proxyErr := liveProxyFromEnv()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	report := map[string]any{
		"endpoint":  liveProxyTraceURL,
		"proxy":     liveProxyLabel(proxy),
		"proxy_set": proxy != nil,
		"scope": "egress identity only. The TLS handshake is the same Chrome-shaped uTLS hello " +
			"on both rows, so the only variable between them is the egress IP. " + liveProxyDirectHTTPWarning,
	}
	if proxyErr != nil {
		report["proxy_error"] = proxyErr.Error()
		return writeJSON(filepath.Join(out, "proxy-check.json"), report)
	}

	// Direct first, with LIVE_PROXY cleared for that one transport, so the two
	// rows are comparable even when the variable is set in the environment.
	saved := os.Getenv(liveProxyEnv)
	if err := os.Unsetenv(liveProxyEnv); err != nil {
		return err
	}
	direct, directErr := liveProxyTrace(ctx, liveChromeTransport(), liveChromeUA)
	if saved != "" {
		if err := os.Setenv(liveProxyEnv, saved); err != nil {
			return err
		}
	}
	if directErr != nil {
		report["direct_error"] = directErr.Error()
	} else {
		report["direct"] = direct
	}

	if proxy != nil {
		proxied, err := liveProxyTrace(ctx, liveChromeTransport(), liveChromeUA)
		if err != nil {
			report["proxied_error"] = err.Error()
		} else {
			report["proxied"] = proxied
			if directErr == nil {
				report["egress_changed"] = direct["ip"] != proxied["ip"]
				report["loc_changed"] = direct["loc"] != proxied["loc"]
			}
		}
	}
	fmt.Printf("proxy check: proxy=%s direct_ip=%v proxied_ip=%v changed=%v\n",
		liveProxyLabel(proxy), direct["ip"], valueOrNil(report, "proxied", "ip"), report["egress_changed"])
	return writeJSON(filepath.Join(out, "proxy-check.json"), report)
}

// valueOrNil reads a nested field for the one-line summary without panicking
// when the row is absent because its request failed.
func valueOrNil(report map[string]any, row, key string) any {
	fields, ok := report[row].(map[string]string)
	if !ok {
		return nil
	}
	return fields[key]
}
