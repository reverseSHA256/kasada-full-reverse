package main

// The CONNECT tunnel is written by hand (liveproxy.go), so its request line,
// its Host, its credential encoding and its failure handling are tested
// against a fake proxy rather than assumed. The failures these cover are the
// ones that present as "the proxy did nothing": a dropped credential reads as
// 407, a Host naming the proxy reads as a refused target, and a silently
// ignored LIVE_PROXY reads as a successful direct run.
import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeProxy accepts one connection, records the CONNECT request it was sent
// and answers with the given status line.
func fakeProxy(t *testing.T, status string, trailing string) (addr string, request <-chan []string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	seen := make(chan []string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			seen <- nil
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		reader := bufio.NewReader(conn)
		lines := []string{}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			lines = append(lines, line)
		}
		seen <- lines
		conn.Write([]byte("HTTP/1.1 " + status + "\r\n\r\n" + trailing))
		// Hold the connection open so the caller sees the reply rather than a
		// reset, which is how a real proxy behaves after a 200.
		time.Sleep(200 * time.Millisecond)
	}()
	return listener.Addr().String(), seen
}

func TestLiveProxyConnectWritesChromeShapedTunnelRequest(t *testing.T) {
	addr, requests := fakeProxy(t, "200 Connection established", "")
	proxy, err := url.Parse("http://user-x:secret@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := liveProxyConnect(context.Background(), dialer, proxy, "sso.secureserver.net:443")
	if err != nil {
		t.Fatalf("CONNECT through a 200 proxy failed: %v", err)
	}
	conn.Close()
	lines := <-requests
	if len(lines) == 0 {
		t.Fatal("the fake proxy recorded no request")
	}
	if lines[0] != "CONNECT sso.secureserver.net:443 HTTP/1.1" {
		t.Fatalf("request line is %q", lines[0])
	}
	var host, auth string
	for _, line := range lines[1:] {
		if name, value, ok := strings.Cut(line, ": "); ok {
			switch strings.ToLower(name) {
			case "host":
				host = value
			case "proxy-authorization":
				auth = value
			}
		}
	}
	// The Host names the TARGET. Naming the proxy here is accepted by some
	// gateways and refused by others, which is a confusing intermittent
	// failure rather than an obvious one.
	if host != "sso.secureserver.net:443" {
		t.Fatalf("Host is %q, want the tunnel target", host)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user-x:secret"))
	if auth != want {
		t.Fatalf("Proxy-Authorization is %q, want %q", auth, want)
	}
}

func TestLiveProxyConnectReportsRefusal(t *testing.T) {
	addr, _ := fakeProxy(t, "407 Proxy Authentication Required", "")
	proxy, _ := url.Parse("http://" + addr)
	_, err := liveProxyConnect(context.Background(), &net.Dialer{Timeout: 5 * time.Second}, proxy, "example.invalid:443")
	if err == nil {
		t.Fatal("a 407 from the proxy was treated as a working tunnel")
	}
	if !strings.Contains(err.Error(), "407") {
		t.Fatalf("the error does not carry the status: %v", err)
	}
}

func TestLiveProxyConnectRefusesDataAfterTheReply(t *testing.T) {
	// Bytes buffered past the headers would belong to the TLS handshake and
	// cannot be pushed back, so the tunnel is refused instead of handing TLS a
	// stream that is already short.
	addr, _ := fakeProxy(t, "200 Connection established", "stray-bytes")
	proxy, _ := url.Parse("http://" + addr)
	_, err := liveProxyConnect(context.Background(), &net.Dialer{Timeout: 5 * time.Second}, proxy, "example.invalid:443")
	if err == nil {
		t.Fatal("a proxy that sent data after the reply was accepted")
	}
	if !strings.Contains(err.Error(), "after the CONNECT reply") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLiveProxyFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		setting string
		want    string
		wantErr bool
	}{
		{name: "unset", setting: "", want: "direct"},
		// Vendors print endpoints without a scheme; that form is accepted.
		{name: "bare host and port", setting: "gw.example.com:823", want: "http://gw.example.com:823"},
		{name: "with credentials", setting: "http://u:p@gw.example.com:823", want: "http://gw.example.com:823"},
		{name: "no port", setting: "http://gw.example.com", wantErr: true},
		{name: "unsupported scheme", setting: "socks5://gw.example.com:1080", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(liveProxyEnv, c.setting)
			if c.setting == "" {
				os.Unsetenv(liveProxyEnv)
			}
			proxy, err := liveProxyFromEnv()
			if c.wantErr {
				if err == nil {
					t.Fatalf("%q was accepted", c.setting)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The label must never carry the credential: it reaches evidence files.
			if got := liveProxyLabel(proxy); got != c.want {
				t.Fatalf("label is %q, want %q", got, c.want)
			}
			if strings.Contains(liveProxyLabel(proxy), "p@") || strings.Contains(liveProxyLabel(proxy), "secret") {
				t.Fatal("the label leaked a credential")
			}
		})
	}
}

func TestBase64StdEncodeMatchesTheStandardLibrary(t *testing.T) {
	// Every pad length, because the hand-written encoder exists only to keep
	// the CONNECT header readable beside the request.
	for _, s := range []string{"", "a", "ab", "abc", "abcd", "user:pass", "27c7:f890e8a8", "\x00\xff\xfe"} {
		if got, want := base64StdEncode(s), base64.StdEncoding.EncodeToString([]byte(s)); got != want {
			t.Fatalf("base64StdEncode(%q) = %q, want %q", s, got, want)
		}
	}
}
