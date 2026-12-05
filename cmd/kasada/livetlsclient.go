package main

// The browser-shaped HTTP client: TLS, HTTP/2 and cookies all from
// bogdanfinn/tls-client (user's instruction, 2026-10-22: "better use this tls
// fully ... Use this tls also on jar cokkies").
//
// What this closes that the previous uTLS transport could not. uTLS shapes the
// ClientHello and nothing above it, so three measured divergences survived it
// (remaining.md §1.3a): Go's own HTTP/2 SETTINGS frame
// `2:0;4:4194304;5:1048576;6:10485760` against Chrome's
// `1:65536;2:0;4:6291456;6:262144`, Go's sorted pseudo-header order `a,m,p,s`
// against Chrome's `m,a,s,p`, and the missing extension 0xCA34, which we could
// only send with an EMPTY payload — and Cloudflare answered that with
// `tls: illegal parameter`, so it had to be left off.
//
// profiles.Chrome_152 carries all three correctly: the SETTINGS map and its
// order, the pseudo-header order, Chrome's connection-flow window
// (15,663,105), and 0xCA34 with the REAL shuffled trust-anchor payload. It
// also brings X25519MLKEM768 key shares, BoringSSL GREASE ECH and brotli
// certificate compression, none of which the old spec had.
//
// The User-Agent does NOT come from here. It stays the one declared value in
// liveuseragent.go (Chrome 155) or the caller's config, per the standing rule
// that one UA is used everywhere. Chrome_152 is simply the newest TLS profile
// the library ships; the handshake shape changes far more slowly than the UA
// string, and mixing them is deliberate and recorded rather than accidental.

import (
	"bytes"
	"fmt"
	"io"
	nethttp "net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// liveChromeHeaderOrder is the order the request headers are written in.
//
// DECLARED, NOT MEASURED, and that is stated because every other value in this
// tree is measured. Wire order cannot be read from anything we hold: all four
// HARs (the user's own captures and the native one) are written by WebInspector
// and are ASCII-SORTED — verified, `sorted_ascii=True` for every entry — and
// CDP's requestWillBeSentExtraInfo sorts its header object too. CDP is now
// banned by the user besides. Measuring it needs a loopback listener plus a
// request the user's own browser makes by hand, which is an open item.
//
// The list follows Chrome's documented construction: the content headers, then
// the client hints, then the User-Agent, then Accept, then the fetch-metadata
// group, then Referer, then the encoding/language pair, Cookie, and author
// headers last. Any header not named here is written after these, which is
// where the x-kpsdk-* names are placed explicitly so they cannot drift there
// silently.
// liveSafariHeaderOrder is the order sent with a Safari TLS profile.
//
// DECLARED, like the Chrome list, and for the same reason: no capture we hold
// preserves wire order. It follows Safari's documented construction — the
// content headers, then Accept, then the author headers, then User-Agent,
// Referer and the language/encoding pair, Cookie last — and it differs from
// Chrome's in that Safari sends no sec-ch-ua client hints and no
// sec-fetch-metadata group of Chrome's shape.
//
// Safari's pseudo-header order (`:method, :scheme, :path, :authority`) and its
// HTTP/2 SETTINGS (`3:100;4:4194304`, flow 10,485,760) come from the profile
// itself, not from this list.
var liveSafariHeaderOrder = []string{
	"content-length",
	"content-type",
	"accept",
	"origin",
	// The x-kpsdk-* order is MEASURED, from the SDK's own bytecode: on the /tl
	// XHR the program calls setRequestHeader in exactly this sequence
	// (evidence/2026-10-22/opcode-tlresp/vm/go-requests-904.json, host events
	// 4763-4767): Content-Type, x-kpsdk-v, x-kpsdk-ct, x-kpsdk-im, x-kpsdk-dt.
	// A browser emits author-set headers in the order the author set them, so
	// that is the order the real /tl carries. cd, h and r ride on the protected
	// requests, whose order is not measured; they follow the measured ones.
	"x-kpsdk-v",
	"x-kpsdk-ct",
	"x-kpsdk-im",
	"x-kpsdk-dt",
	"x-kpsdk-cd",
	"x-kpsdk-h",
	"x-kpsdk-r",
	"client-id",
	"user-agent",
	"referer",
	"accept-language",
	"accept-encoding",
	"cookie",
	"priority",
}

var liveChromeHeaderOrder = []string{
	"content-length",
	"pragma",
	"cache-control",
	"sec-ch-ua",
	"sec-ch-ua-mobile",
	"sec-ch-ua-platform",
	"upgrade-insecure-requests",
	"user-agent",
	"content-type",
	"accept",
	"origin",
	// The x-kpsdk-* order is MEASURED, from the SDK's own bytecode: on the /tl
	// XHR the program calls setRequestHeader in exactly this sequence
	// (evidence/2026-10-22/opcode-tlresp/vm/go-requests-904.json, host events
	// 4763-4767): Content-Type, x-kpsdk-v, x-kpsdk-ct, x-kpsdk-im, x-kpsdk-dt.
	// A browser emits author-set headers in the order the author set them, so
	// that is the order the real /tl carries. cd, h and r ride on the protected
	// requests, whose order is not measured; they follow the measured ones.
	"x-kpsdk-v",
	"x-kpsdk-ct",
	"x-kpsdk-im",
	"x-kpsdk-dt",
	"x-kpsdk-cd",
	"x-kpsdk-h",
	"x-kpsdk-r",
	"client-id",
	"sec-fetch-site",
	"sec-fetch-mode",
	"sec-fetch-user",
	"sec-fetch-dest",
	"referer",
	"accept-encoding",
	"accept-language",
	"priority",
	"cookie",
}

// liveTLSClientProfile resolves the client profile. Chrome_152 is the newest
// Chrome profile in tls-client v1.17.0; LIVE_TLS_PROFILE names another by the
// library's own key (e.g. "chrome_152_PSK") so a profile question can be
// answered in one run instead of a code change.
func liveTLSClientProfile() (profiles.ClientProfile, string, error) {
	name := strings.TrimSpace(os.Getenv("LIVE_TLS_PROFILE"))
	if name == "" {
		// Default: chrome_152, the newest Chrome profile the library ships
		// (user, 2026-10-28: "chrome_152 use this profiles ... also tls should
		// make new session everytime"). The non-PSK variant is the one that
		// matches that instruction: chrome_152_PSK offers pre_shared_key and
		// RESUMES the previous session, while chrome_152 negotiates a fresh
		// session on every handshake.
		//
		// This also ends the Safari-handshake/Chrome-UA mismatch the earlier
		// default carried: the UA is Chrome 156 by instruction, and now the
		// handshake is Chrome too.
		if chrome, ok := profiles.MappedTLSClients["chrome_152"]; ok {
			return chrome, "chrome_152", nil
		}
		return profiles.Chrome_152, "chrome_152", nil
	}
	// The alternative, kept because it is the one MEASURED to reach parity
	// (evidence/2026-10-22/tlsclient-verify{,-psk}/, tls.peet.ws):
	//
	//   LIVE_TLS_PROFILE  pass           ja4                                    exts
	//   chrome_152_PSK    first contact  t13d1517h2_8daaf6152771_cb7bf5808d99     19
	//   chrome_152_PSK    resumed        t13d1518h2_8daaf6152771_e2d80978ab2e     20
	//   real Chrome 155   -              t13d1518h2_8daaf6152771_e2d80978ab2e     20
	profile, ok := profiles.MappedTLSClients[name]
	if !ok {
		return profiles.ClientProfile{}, "", fmt.Errorf("LIVE_TLS_PROFILE %q is not a tls-client profile key", name)
	}
	return profile, name, nil
}

// liveBrowserClient is the one HTTP client the live chain uses. It owns the
// cookie jar as well, so cookies, TLS and HTTP/2 all come from the same
// browser-shaped stack rather than being split between net/http and uTLS.
type liveBrowserClient struct {
	client  tlsclient.HttpClient
	jar     tlsclient.CookieJar
	profile string
	order   []string
	// sameSiteNone names the cookies last set with SameSite=None. Requests
	// marked liveCrossSiteHeader carry only those (Chrome withholds Lax
	// cookies from a cross-site iframe; twitch NetLog 2026-10-26).
	sameSiteNone map[string]bool
}

// liveCrossSiteHeader marks a request made from a cross-site context. It is
// stripped before sending.
const liveCrossSiteHeader = "X-Live-Cross-Site-Context"

func (c *liveBrowserClient) learnSameSite(cookies []*fhttp.Cookie) {
	if c.sameSiteNone == nil {
		c.sameSiteNone = map[string]bool{}
	}
	for _, cookie := range cookies {
		c.sameSiteNone[cookie.Name] = cookie.SameSite == fhttp.SameSiteNoneMode
	}
}

func (c *liveBrowserClient) crossSiteAllowed(name string) bool { return c.sameSiteNone[name] }

// liveHeaderOrderFor picks the header order that belongs with the TLS profile,
// so the two halves of the fingerprint cannot disagree by accident: a Safari
// handshake sends Safari's order, a Chrome handshake sends Chrome's.
func liveHeaderOrderFor(profile string) []string {
	if strings.HasPrefix(strings.ToLower(profile), "safari") {
		return liveSafariHeaderOrder
	}
	return liveChromeHeaderOrder
}

// newLiveBrowserClientHTTP1 is the same client pinned to HTTP/1.1. Real Chrome
// negotiated http/1.1 on the sso /tl (measured), and a server can answer
// differently per protocol, so the probe sweep needs to be able to ask.
func newLiveBrowserClientHTTP1(timeout time.Duration) (*liveBrowserClient, error) {
	return newLiveBrowserClientWith(timeout, true)
}

func newLiveBrowserClient(timeout time.Duration) (*liveBrowserClient, error) {
	return newLiveBrowserClientWith(timeout, false)
}

func newLiveBrowserClientWith(timeout time.Duration, forceHTTP1 bool) (*liveBrowserClient, error) {
	profile, name, err := liveTLSClientProfile()
	if err != nil {
		return nil, err
	}
	jar := tlsclient.NewCookieJar()
	options := []tlsclient.HttpClientOption{
		tlsclient.WithTimeoutSeconds(int(timeout.Seconds())),
		tlsclient.WithClientProfile(profile),
		tlsclient.WithCookieJar(jar),
		// The chain reads every response itself and must never follow a
		// redirect silently, exactly as the net/http client was configured.
		tlsclient.WithNotFollowRedirects(),
		// Transport sizing for concurrent solves. None of this appears in the
		// ClientHello, so the JA3/JA4 and the Akamai h2 fingerprint are
		// unchanged; it is syscall and connection bookkeeping only.
		//
		// ReadBufferSize defaults to 4 KB in the library. The chain's biggest
		// object is ips.js at ~327 KB on the wire (unique per session, so never
		// cacheable), which is ~80 reads per solve at the default; 64 KB makes
		// it ~5. MaxIdleConnsPerHost defaults to Go's 2, which throttles the
		// legs this chain runs in parallel (page and the cloudflare trace) and
		// forces re-dials through the proxy.
		tlsclient.WithTransportOptions(&tlsclient.TransportOptions{
			ReadBufferSize:      liveTLSBufferBytes(),
			WriteBufferSize:     32 << 10,
			MaxIdleConnsPerHost: 8,
			MaxIdleConns:        64,
			IdleConnTimeout:     liveTLSIdleTimeout(),
		}),
	}
	if forceHTTP1 {
		options = append(options, tlsclient.WithForceHttp1())
	}
	// An egress proxy, when LIVE_PROXY names one. tls-client performs the
	// CONNECT itself and keeps the Chrome handshake, so liveProxyConnect is not
	// needed on this path.
	// LIVE_PROXY_LIST rotates a file of proxies and stamps a wrapping session
	// number (liveproxylist.go); it takes precedence over a single LIVE_PROXY.
	// A broken list is fatal here rather than falling through to a direct
	// connection, which would egress from this machine's own IP.
	proxy, err := liveNextProxy()
	if err != nil {
		return nil, err
	}
	if proxy != "" {
		options = append(options, tlsclient.WithProxyUrl(proxy))
	}
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(), options...)
	if err != nil {
		return nil, err
	}
	return &liveBrowserClient{client: client, jar: jar, profile: name,
		order: liveHeaderOrderFor(name), sameSiteNone: map[string]bool{}}, nil
}

// Profile reports which TLS profile this client is sending, so a run can record
// it instead of the reader having to assume.
func (c *liveBrowserClient) Profile() string { return c.profile }

// Do sends a net/http request through tls-client and returns a net/http
// response, so the rest of the chain keeps working with the standard types.
// The header order is attached here, which is the only place it is set.
func (c *liveBrowserClient) Do(request *nethttp.Request) (*nethttp.Response, error) {
	var body io.Reader
	var payload []byte
	if request.Body != nil {
		read, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		_ = request.Body.Close()
		payload = read
		if len(payload) > 0 {
			body = bytes.NewReader(payload)
		}
	}
	outgoing, err := fhttp.NewRequest(request.Method, request.URL.String(), body)
	if err != nil {
		return nil, err
	}
	for name, values := range request.Header {
		for _, value := range values {
			outgoing.Header.Add(name, value)
		}
	}
	crossSite := outgoing.Header.Get(liveCrossSiteHeader) != ""
	outgoing.Header.Del(liveCrossSiteHeader)
	outgoing.Header[fhttp.HeaderOrderKey] = liveMeasuredOrderFor(request, c.order)
	if request.Host != "" {
		outgoing.Host = request.Host
	}
	// Hide the jar's non-SameSite=None cookies for this one request, then
	// put back any the response did not replace.
	hidden := []*fhttp.Cookie{}
	if crossSite {
		for _, cookie := range c.jar.Cookies(request.URL) {
			if !c.crossSiteAllowed(cookie.Name) {
				hidden = append(hidden, &fhttp.Cookie{Name: cookie.Name, Value: cookie.Value, Path: "/"})
				c.jar.SetCookies(request.URL, []*fhttp.Cookie{{Name: cookie.Name, Value: "", Path: "/", MaxAge: -1}})
			}
		}
	}
	response, err := c.client.Do(outgoing)
	if len(hidden) > 0 {
		replaced := map[string]bool{}
		if err == nil {
			for _, cookie := range response.Cookies() {
				replaced[cookie.Name] = true
			}
		}
		for _, cookie := range hidden {
			if !replaced[cookie.Name] {
				c.jar.SetCookies(request.URL, []*fhttp.Cookie{cookie})
			}
		}
	}
	if err != nil {
		return nil, err
	}
	c.learnSameSite(response.Cookies())

	converted := &nethttp.Response{
		Status:        response.Status,
		StatusCode:    response.StatusCode,
		Proto:         response.Proto,
		ProtoMajor:    response.ProtoMajor,
		ProtoMinor:    response.ProtoMinor,
		Header:        nethttp.Header{},
		Body:          response.Body,
		ContentLength: response.ContentLength,
		Request:       request,
	}
	for name, values := range response.Header {
		for _, value := range values {
			converted.Header.Add(name, value)
		}
	}
	return converted, nil
}

// RoundTrip lets an existing *http.Client-shaped probe send through this stack
// without being rewritten. Cookies are then net/http's business, so this is
// for probes; the live chain uses Do and the tls-client jar.
func (c *liveBrowserClient) RoundTrip(request *nethttp.Request) (*nethttp.Response, error) {
	return c.Do(request)
}

// CloseIdleConnections drops pooled connections so the next request performs a
// fresh handshake. The fingerprint probe needs that to observe resumption.
func (c *liveBrowserClient) CloseIdleConnections() { c.client.CloseIdleConnections() }

// Cookies and SetCookies expose the tls-client jar in net/http terms, so the
// chain's cookie bookkeeping and its saved session state are unchanged.
func (c *liveBrowserClient) Cookies(u *url.URL) []*nethttp.Cookie {
	converted := []*nethttp.Cookie{}
	for _, cookie := range c.jar.Cookies(u) {
		converted = append(converted, liveNetCookie(cookie))
	}
	return converted
}

func (c *liveBrowserClient) SetCookies(u *url.URL, cookies []*nethttp.Cookie) {
	outgoing := []*fhttp.Cookie{}
	for _, cookie := range cookies {
		outgoing = append(outgoing, liveFHTTPCookie(cookie))
	}
	c.jar.SetCookies(u, outgoing)
}

func liveNetCookie(cookie *fhttp.Cookie) *nethttp.Cookie {
	return &nethttp.Cookie{Name: cookie.Name, Value: cookie.Value, Path: cookie.Path,
		Domain: cookie.Domain, Expires: cookie.Expires, RawExpires: cookie.RawExpires,
		MaxAge: cookie.MaxAge, Secure: cookie.Secure, HttpOnly: cookie.HttpOnly,
		SameSite: nethttp.SameSite(cookie.SameSite), Raw: cookie.Raw, Unparsed: cookie.Unparsed}
}

func liveFHTTPCookie(cookie *nethttp.Cookie) *fhttp.Cookie {
	return &fhttp.Cookie{Name: cookie.Name, Value: cookie.Value, Path: cookie.Path,
		Domain: cookie.Domain, Expires: cookie.Expires, RawExpires: cookie.RawExpires,
		MaxAge: cookie.MaxAge, Secure: cookie.Secure, HttpOnly: cookie.HttpOnly,
		SameSite: fhttp.SameSite(cookie.SameSite), Raw: cookie.Raw, Unparsed: cookie.Unparsed}
}

// HeaderOrder reports the order this client sends, so a run records it.
func (c *liveBrowserClient) HeaderOrder() []string { return c.order }

// Chrome 155's real HTTP/1.1 header order for each sso leg, read from two
// NetLog captures (2026-10-25, 2026-10-26; identical). Author headers are not
// in one global order: /mfc puts x-kpsdk-v before sec-ch-ua-platform and /tl
// puts it after sec-ch-ua-mobile, so each leg carries its own measured list.
var (
	liveChromeNavigationOrder = []string{"host", "connection", "sec-ch-ua", "sec-ch-ua-mobile",
		"sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent", "accept",
		"sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
		"sec-fetch-storage-access", "referer",
		"accept-encoding", "accept-language", "cookie"}
	liveChromeSubresourceOrder = []string{"host", "connection", "sec-ch-ua-platform",
		"user-agent", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site",
		"sec-fetch-mode", "sec-fetch-dest", "sec-fetch-storage-access", "referer", "accept-encoding", "accept-language", "cookie"}
	liveChromeMFCOrder = []string{"host", "connection", "x-kpsdk-v", "sec-ch-ua-platform",
		"user-agent", "x-kpsdk-h", "sec-ch-ua", "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site",
		"sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie"}
	// CORS preflight (twitch /mfc, 2026-10-26): no client hints.
	liveChromePreflightOrder = []string{"host", "connection", "accept",
		"access-control-request-method", "access-control-request-headers", "origin",
		"user-agent", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-dest", "referer",
		"accept-encoding", "accept-language"}
	liveChromeTLOrder = []string{"host", "connection", "content-length", "x-kpsdk-ct",
		"sec-ch-ua-platform", "x-kpsdk-dt", "sec-ch-ua", "x-kpsdk-im", "sec-ch-ua-mobile",
		"x-kpsdk-v", "user-agent", "content-type", "accept", "origin", "sec-fetch-site",
		"sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "cookie"}
)

// liveMeasuredOrderFor returns the measured order for a request when its
// shape is one Chrome was captured sending, else the profile default. Only
// with a Chrome TLS profile: a Safari handshake keeps Safari's order.
func liveMeasuredOrderFor(request *nethttp.Request, fallback []string) []string {
	if os.Getenv("LIVE_MEASURED_ORDER") == "off" {
		return fallback
	}
	if len(fallback) > 0 && &fallback[0] == &liveSafariHeaderOrder[0] {
		return fallback
	}
	path := request.URL.Path
	switch {
	case request.Method == nethttp.MethodOptions:
		return liveChromePreflightOrder
	case strings.HasSuffix(path, "/tl"):
		return liveChromeTLOrder
	case strings.HasSuffix(path, "/mfc"):
		return liveChromeMFCOrder
	case request.Header.Get("Sec-Fetch-Mode") == "navigate":
		return liveChromeNavigationOrder
	case request.Header.Get("Sec-Fetch-Mode") == "no-cors":
		return liveChromeSubresourceOrder
	}
	return fallback
}

// ResetCookies gives the client a brand-new cookie jar (tls-client's
// recommended way to clear it) while keeping its open connections, so a pooled
// client starts every solve as a fresh session without paying the proxy
// CONNECT + TLS handshake again.
func (c *liveBrowserClient) ResetCookies() {
	jar := tlsclient.NewCookieJar()
	c.client.SetCookieJar(jar)
	c.jar = jar
	c.sameSiteNone = map[string]bool{}
	// A reused client must not carry its TLS session into the next solve
	// (user, 2026-10-28: "tls should make new session everytime"). Closing the
	// idle connections forces a fresh ClientHello and a fresh session rather
	// than resuming the previous solve's. LIVE_TLS_KEEP_SESSION=1 keeps the
	// warm connections instead, which is faster but makes consecutive solves
	// share one TLS session.
	if os.Getenv("LIVE_TLS_KEEP_SESSION") != "1" {
		c.client.CloseIdleConnections()
	}
}

// Proxy reports the egress this client currently dials through, "" when direct.
func (c *liveBrowserClient) Proxy() string { return c.client.GetProxy() }

// RotateProxy moves a pooled client onto a new exit: the NEXT proxy in
// LIVE_PROXY_LIST, else LIVE_PROXY with a fresh session (liveproxysticky.go).
// Measured 2026-10-30: a 48-client pool held 48 exits for thousands of solves
// and Kasada rate-limited them (52 of 59 failures were /fp issuing no
// challenge). With no proxy configured it does nothing, never drops to direct.
func (c *liveBrowserClient) RotateProxy() error {
	proxy, err := liveNextProxy()
	if err != nil {
		return err
	}
	if proxy == "" {
		return nil
	}
	if err = c.client.SetProxy(proxy); err != nil {
		return fmt.Errorf("rotate proxy: %w", err)
	}
	return nil
}

// ProxySession is the session id of the exit this client is on, "" when it
// has none (direct, or a provider without a session field).
func (c *liveBrowserClient) ProxySession() string { return liveProxySessionLabel(c.Proxy()) }

// liveNextProxy is the proxy for a new client or a new solve: the next
// LIVE_PROXY_LIST entry, else LIVE_PROXY with a fresh session, else "".
// A broken list is fatal rather than falling through to a direct connection,
// which would egress from this machine's own IP.
func liveNextProxy() (string, error) {
	listed, err := liveProxyListEntry()
	if err != nil || listed != "" {
		return listed, err
	}
	if proxy := strings.TrimSpace(os.Getenv("LIVE_PROXY")); proxy != "" {
		return liveProxyForNewClient(proxy), nil
	}
	return "", nil
}

// liveProxyForNewClient gives each client its own proxy session when LIVE_PROXY
// carries a {session} placeholder, e.g.
//
//	http://user-session-{session}-time-1s:pass@gw.example.com:33294
//
// Measured 2026-10-28 (remaining.md §11.78): the chain downloads ~1 MB a solve,
// and ips.js (~680 KB) is unique per session so it can never be cached. Forcing
// every solve through ONE gateway session saturated that session's bandwidth:
// at 150 concurrent, ips.js went 2.2 s -> 20-25 s, every other leg slowed with
// it, and the reads died as "context deadline exceeded while reading body" -
// while CPU sat at 2.6 of 15 cores. One session per client spreads the bytes
// over separate lanes instead.
//
// Since 2026-10-30 it also rewrites a literal `session-<digits>` and raises a
// short `time-` window, so a pasted provider line works unedited
// (liveproxysticky.go).
func liveProxyForNewClient(proxy string) string {
	return liveProxyPerSolve(proxy)
}

var (
	liveProxySession     atomic.Uint64
	liveProxySessionBase = uint64(time.Now().UnixNano() % 1000000)
)

// liveTLSBufferBytes is the per-connection read buffer. LIVE_TLS_READ_KB
// overrides it; the library's own default is 4 KB.
func liveTLSBufferBytes() int {
	if kb, err := strconv.Atoi(os.Getenv("LIVE_TLS_READ_KB")); err == nil && kb > 0 {
		return kb << 10
	}
	return 64 << 10
}

// liveTLSIdleTimeout keeps an idle keep-alive connection for this long. A
// sticky-proxy session is only worth warming if the connection outlives the
// gap between solves; LIVE_TLS_IDLE_S overrides.
func liveTLSIdleTimeout() *time.Duration {
	seconds := 90
	if v, err := strconv.Atoi(os.Getenv("LIVE_TLS_IDLE_S")); err == nil && v >= 0 {
		seconds = v
	}
	d := time.Duration(seconds) * time.Second
	return &d
}
