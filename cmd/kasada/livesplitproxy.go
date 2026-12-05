package main

// -mode live-split-proxy: split-brain experiment (2026-10-26). Real Chrome is
// pointed at this proxy (--proxy-server, --ignore-certificate-errors; no CDP).
// Every host is tunnelled untouched except the Kasada host (-reference, e.g.
// k.twitchcdn.net), which is terminated here and re-sent through OUR transport
// (tls-client, Chrome profile, measured header order). Chrome's own ips.js
// produces the /tl body, so the run answers one question: does a real browser's
// body pass when it travels over our transport?
//
// LIVE_SPLIT_TL_BODY=<file> (mode B, later) replaces the /tl body.

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

func liveSplitCert(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func liveSplitProxy(listen, kasadaHost, out string) error {
	if listen == "" {
		listen = "127.0.0.1:8899"
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	cert, err := liveSplitCert(kasadaHost)
	if err != nil {
		return err
	}
	client, err := newLiveBrowserClient(60 * time.Second)
	if err != nil {
		return err
	}
	logFile, err := os.Create(filepath.Join(out, "split.jsonl"))
	if err != nil {
		return err
	}
	defer logFile.Close()
	var mu sync.Mutex
	logLine := func(v map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(v)
		logFile.Write(append(b, '\n'))
		fmt.Println(string(b))
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	fmt.Printf("split proxy on %s, intercepting %s\n", listen, kasadaHost)
	seq := 0
	self, _ := os.Executable()
	splitVM := &liveSplitVM{}
	var fpURL string
	var fpDoc []byte
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(conn net.Conn) {
			defer conn.Close()
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil || req.Method != http.MethodConnect {
				return
			}
			host := req.Host
			if strings.Split(host, ":")[0] != kasadaHost {
				upstream, err := net.DialTimeout("tcp", host, 15*time.Second)
				if err != nil {
					conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer upstream.Close()
				conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go io.Copy(upstream, br)
				io.Copy(conn, upstream)
				return
			}
			conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			tconn := tls.Server(&liveBufferedConn{Conn: conn, r: br}, &tls.Config{
				Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
			if err := tconn.Handshake(); err != nil {
				return
			}
			tr := bufio.NewReader(tconn)
			for {
				in, err := http.ReadRequest(tr)
				if err != nil {
					return
				}
				body, _ := io.ReadAll(in.Body)
				in.Body.Close()
				mu.Lock()
				seq++
				n := seq
				mu.Unlock()
				target := "https://" + kasadaHost + in.URL.RequestURI()
				outReq, _ := http.NewRequest(in.Method, target, bytes.NewReader(body))
				for k, vs := range in.Header {
					for _, v := range vs {
						outReq.Header.Add(k, v)
					}
				}
				// Chrome's own Cookie header is forwarded; the jar must add none.
				for _, c := range client.jar.Cookies(outReq.URL) {
					client.jar.SetCookies(outReq.URL, []*fhttp.Cookie{{Name: c.Name, Value: "", Path: "/", MaxAge: -1}})
				}
				path := in.URL.Path
				if strings.HasSuffix(path, "/tl") {
					os.WriteFile(filepath.Join(out, fmt.Sprintf("%03d-tl-request.body", n)), body, 0600)
				}
				swapReport := map[string]any{}
				if strings.HasSuffix(path, "/tl") {
					if d, derr := time.ParseDuration(os.Getenv("LIVE_SPLIT_TL_DELAY")); derr == nil && d > 0 {
						time.Sleep(d)
						swapReport["delay"] = d.String()
					}
					if os.Getenv("LIVE_SPLIT_OURS") != "" && splitVM.done != nil {
						if next, serr := splitVM.swap(body, swapReport); serr != nil {
							swapReport["swap_error"] = serr.Error()
						} else {
							body = next
						}
					}
					outReq, _ = http.NewRequest(in.Method, target, bytes.NewReader(body))
					for k, vs := range in.Header {
						for _, v := range vs {
							outReq.Header.Add(k, v)
						}
					}
					outReq.Header.Set("Content-Length", fmt.Sprint(len(body)))
					outReq.ContentLength = int64(len(body))
				}
				resp, err := client.Do(outReq)
				if err != nil {
					logLine(map[string]any{"n": n, "path": path, "error": err.Error()})
					tconn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				line := map[string]any{"n": n, "method": in.Method, "path": path, "status": resp.StatusCode,
					"proto": resp.Proto, "r": resp.Header.Get("x-kpsdk-r"), "len": len(raw),
					"cookie_names": liveCookieNames(in.Header.Get("Cookie"))}
				if strings.HasSuffix(path, "/fp") && resp.StatusCode == 429 {
					fpURL, fpDoc = target, liveSplitDecode(raw, resp.Header)
				}
				if strings.HasSuffix(path, "/ips.js") && os.Getenv("LIVE_SPLIT_OURS") != "" && fpDoc != nil {
					traceReq, _ := http.NewRequest(http.MethodGet, liveCloudflareTraceURL, nil)
					traceReq.Header.Set("Accept", "*/*")
					var trace []byte
					if tr, terr := client.Do(traceReq); terr == nil {
						tb, _ := io.ReadAll(tr.Body)
						tr.Body.Close()
						trace = liveSplitDecode(tb, tr.Header)
					}
					splitVM.start(self, filepath.Join(out, "ourvm"), fpURL, fpDoc, liveSplitDecode(raw, resp.Header), trace)
					line["vm_started"] = true
				}
				if len(swapReport) > 0 {
					line["swap"] = swapReport
				}
				if strings.HasSuffix(path, "/tl") {
					line["body"] = string(raw)
					os.WriteFile(filepath.Join(out, fmt.Sprintf("%03d-tl-response.body", n)), raw, 0600)
				}
				logLine(line)
				var w bytes.Buffer
				fmt.Fprintf(&w, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
				for k, vs := range resp.Header {
					lk := strings.ToLower(k)
					if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
						continue
					}
					for _, v := range vs {
						fmt.Fprintf(&w, "%s: %s\r\n", k, v)
					}
				}
				fmt.Fprintf(&w, "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n", len(raw))
				w.Write(raw)
				if _, err := tconn.Write(w.Bytes()); err != nil {
					return
				}
			}
		}(conn)
	}
}

func liveCookieNames(header string) []string {
	names := []string{}
	for _, part := range strings.Split(header, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			names = append(names, name)
		}
	}
	return names
}

type liveBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *liveBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
