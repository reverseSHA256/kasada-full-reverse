package main

// Route the live HTTP legs through an egress proxy, WITHOUT losing the
// Chrome-shaped TLS handshake.
//
// Why this is not just http.Transport.Proxy: net/http only calls
// DialTLSContext for a DIRECT https dial. Set Transport.Proxy and net/http
// takes over the https path itself — it dials the proxy, writes CONNECT, and
// then performs the TLS handshake with crypto/tls and TLSClientConfig. That
// silently throws away uTLS, so the ClientHello reverts to Go's default and
// JA4 goes back to `t13d1312h2_f57a46bbacb6_…` (livechrometransport.go's
// table). Measuring "does the egress IP matter" through a transport that also
// changed the TLS fingerprint would answer neither question.
//
// So the CONNECT is written here and the tunnelled connection is handed to
// uTLS, which keeps the Chrome ClientHello and changes exactly one variable:
// the egress IP.
//
// SCOPE: https only. Every leg of the live chain is https (p.js, /fp, /mfc,
// /tl, /integrity, cloudflare.com/cdn-cgi/trace), so there is no plain-http
// leg to proxy; a plain-http request still goes direct and
// liveProxyDirectHTTPWarning says so rather than leaking it quietly.
//
// The proxy is read from the LIVE_PROXY environment variable and never from a
// source file, because it carries credentials. CLAUDE.md keeps header values
// and session material in private evidence only, and the same applies here:
// liveProxyLabel() renders host:port WITHOUT the user or password, and that is
// the only form written to an evidence manifest.
import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// liveProxyEnv is the variable the proxy is read from.
const liveProxyEnv = "LIVE_PROXY"

// liveProxyFromEnv returns the configured egress proxy, or nil when none is
// set. A bare `host:port` is accepted and read as http, because that is how
// proxy vendors print their endpoints; anything else must name its scheme.
func liveProxyFromEnv() (*url.URL, error) {
	setting := strings.TrimSpace(os.Getenv(liveProxyEnv))
	if setting == "" {
		return nil, nil
	}
	if !strings.Contains(setting, "://") {
		setting = "http://" + setting
	}
	parsed, err := url.Parse(setting)
	if err != nil {
		return nil, fmt.Errorf("%s is not a URL: %w", liveProxyEnv, err)
	}
	switch parsed.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("%s scheme %q is not supported; only http and https CONNECT proxies are",
			liveProxyEnv, parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("%s names no host", liveProxyEnv)
	}
	if parsed.Port() == "" {
		return nil, fmt.Errorf("%s names no port", liveProxyEnv)
	}
	return parsed, nil
}

// liveProxyLabel renders a proxy for logs and manifests with the credentials
// removed. The user name is part of the credential for rotating-gateway
// providers (it selects country and session), so it is dropped too.
func liveProxyLabel(proxy *url.URL) string {
	if proxy == nil {
		return "direct"
	}
	return proxy.Scheme + "://" + proxy.Host
}

// liveProxyDirectHTTPWarning names the one case this file does not cover.
const liveProxyDirectHTTPWarning = "plain-http requests are NOT proxied; the live chain is https throughout"

// liveProxyConnect dials the proxy and opens a tunnel to addr with CONNECT.
// The returned connection carries raw bytes to addr, ready for a TLS
// handshake.
func liveProxyConnect(ctx context.Context, dialer *net.Dialer, proxy *url.URL, addr string) (net.Conn, error) {
	raw, err := dialer.DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", liveProxyLabel(proxy), err)
	}
	// A deadline covers the whole handshake with the proxy. Without it a proxy
	// that accepts the connection and then says nothing hangs the run, which is
	// exactly how a bad credential presents on some gateways.
	deadline := time.Now().Add(30 * time.Second)
	if due, ok := ctx.Deadline(); ok && due.Before(deadline) {
		deadline = due
	}
	if err = raw.SetDeadline(deadline); err != nil {
		raw.Close()
		return nil, err
	}
	// Host is the TARGET, not the proxy: that is what identifies the tunnel.
	request := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		credential := proxy.User.Username() + ":" + password
		request += "Proxy-Authorization: Basic " + base64StdEncode(credential) + "\r\n"
	}
	request += "Proxy-Connection: Keep-Alive\r\n\r\n"
	if _, err = raw.Write([]byte(request)); err != nil {
		raw.Close()
		return nil, fmt.Errorf("write CONNECT to %s: %w", liveProxyLabel(proxy), err)
	}
	reader := bufio.NewReader(raw)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("read CONNECT reply from %s: %w", liveProxyLabel(proxy), err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw.Close()
		// The status is the whole diagnosis: 407 is a bad credential, 403 a
		// refused target, 502 an unreachable one.
		return nil, fmt.Errorf("proxy %s refused CONNECT %s: %s",
			liveProxyLabel(proxy), addr, resp.Status)
	}
	// Anything buffered past the headers would be TLS bytes the handshake must
	// see, and they cannot be pushed back into the socket. A proxy that does
	// this is refused rather than silently corrupting the handshake.
	if reader.Buffered() > 0 {
		raw.Close()
		return nil, errors.New("proxy sent data after the CONNECT reply; tunnel cannot be handed to TLS")
	}
	// Clear the handshake deadline; the transport's own timeouts take over.
	if err = raw.SetDeadline(time.Time{}); err != nil {
		raw.Close()
		return nil, err
	}
	return raw, nil
}

// base64StdEncode is spelled out rather than imported into the dial path so
// the CONNECT header shape is readable beside the request it belongs to.
func base64StdEncode(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	in := []byte(s)
	out := make([]byte, 0, (len(in)+2)/3*4)
	for i := 0; i < len(in); i += 3 {
		var block [3]byte
		n := copy(block[:], in[i:])
		out = append(out, alphabet[block[0]>>2], alphabet[(block[0]&0x03)<<4|block[1]>>4])
		if n > 1 {
			out = append(out, alphabet[(block[1]&0x0f)<<2|block[2]>>6])
		} else {
			out = append(out, '=')
		}
		if n > 2 {
			out = append(out, alphabet[block[2]&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
