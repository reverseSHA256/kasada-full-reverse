package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Capture one public, unauthenticated HTTPS page fetch. The BPF filter uses
// fixed resolved destination addresses and never captures unrelated traffic.
// This establishes TLS transport evidence, not the protected-request flow.
func publicCapture(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", "www.twitch.tv")
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("no Twitch IPv4 destination")
	}
	ip := ips[0].String()
	pcap := filepath.Join(out, "twitch-public.pcapng")
	args := []string{"-i", "en0", "-f", "host " + ip + " and tcp port 443", "-a", "duration:12", "-w", pcap}
	cmd := exec.CommandContext(ctx, filepath.Join(home, "Applications/Wireshark.app/Contents/MacOS/dumpcap"), args...)
	log, err := os.Create(filepath.Join(out, "dumpcap.log"))
	if err != nil {
		return err
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		return err
	}
	// Wait until dumpcap announces the capture file, rather than assuming
	// a sleeping process has successfully acquired a BPF device.
	ready := false
	for i := 0; i < 50; i++ {
		b, _ := os.ReadFile(log.Name())
		if strings.Contains(string(b), "File:") {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("dumpcap did not become ready; see private log")
	}
	transport := &http.Transport{DialContext: func(c context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, network, net.JoinHostPort(ip, "443"))
	}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	response, requestErr := client.Get("https://www.twitch.tv/")
	report := map[string]any{"started_utc": start.UTC().Format(time.RFC3339Nano), "host": "www.twitch.tv", "endpoint": "/", "method": "GET", "destination_ip": ip, "capture_command": append([]string{cmd.Path}, args...), "limitations": []string{"Unauthenticated public page fetch; not a protected application request or replay of the HAR.", "TLS ciphertext establishes SNI, timing and sizes, not plaintext header values."}}
	if requestErr != nil {
		report["request_error"] = requestErr.Error()
	} else {
		report["status"] = response.StatusCode
		report["header_names"] = func() []string {
			names := []string{}
			for name := range response.Header {
				names = append(names, name)
			}
			return names
		}()
		n, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 8<<20))
		_ = response.Body.Close()
		report["response_bytes_read"] = n
		if readErr != nil {
			report["read_error"] = readErr.Error()
		}
	}
	report["duration_ms"] = time.Since(start).Milliseconds()
	transport.CloseIdleConnections()
	if err = cmd.Wait(); err != nil {
		report["capture_error"] = err.Error()
	}
	if b, err := os.ReadFile(pcap); err == nil {
		report["pcap_sha256"] = digest(b)
	}
	return writeJSON(filepath.Join(out, "public-request.json"), report)
}
