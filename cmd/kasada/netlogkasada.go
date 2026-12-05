package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// netlogKasada pulls the Kasada legs out of a real-Chrome NetLog
// (--net-log-capture-mode=Everything): the /fp document (fp.body), the
// /tl request body (tl-request.body, from SSL plaintext), the /tl response
// headers and body, and a summary with the /fp Date header for replay -at.
func netlogKasada(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var log struct {
		Constants struct {
			Types map[string]int `json:"logEventTypes"`
		} `json:"constants"`
		Events []struct {
			Time   string `json:"time"`
			Type   int    `json:"type"`
			Source struct {
				ID int `json:"id"`
			} `json:"source"`
			Params map[string]any `json:"params"`
		} `json:"events"`
	}
	if err = json.Unmarshal(raw, &log); err != nil {
		return err
	}
	t := log.Constants.Types
	urls, bodies, headers := map[int]string{}, map[int][]byte{}, map[int][]string{}
	sent := map[int][]byte{}
	reqHeaders := map[int][]string{}
	for _, e := range log.Events {
		switch e.Type {
		case t["URL_REQUEST_START_JOB"]:
			if u, ok := e.Params["url"].(string); ok {
				urls[e.Source.ID] = u
			}
		case t["URL_REQUEST_JOB_FILTERED_BYTES_READ"]:
			if b, ok := e.Params["bytes"].(string); ok {
				chunk, _ := base64.StdEncoding.DecodeString(b)
				bodies[e.Source.ID] = append(bodies[e.Source.ID], chunk...)
			}
		case t["HTTP_TRANSACTION_READ_RESPONSE_HEADERS"]:
			if list, ok := e.Params["headers"].([]any); ok {
				for _, h := range list {
					headers[e.Source.ID] = append(headers[e.Source.ID], fmt.Sprint(h))
				}
			}
		case t["HTTP_TRANSACTION_SEND_REQUEST_HEADERS"], t["HTTP_TRANSACTION_HTTP2_SEND_REQUEST_HEADERS"]:
			if line, ok := e.Params["line"].(string); ok {
				reqHeaders[e.Source.ID] = append(reqHeaders[e.Source.ID], strings.TrimSpace(line))
			}
			if list, ok := e.Params["headers"].([]any); ok {
				for _, h := range list {
					reqHeaders[e.Source.ID] = append(reqHeaders[e.Source.ID], fmt.Sprint(h))
				}
			}
		case t["SSL_SOCKET_BYTES_SENT"]:
			if b, ok := e.Params["bytes"].(string); ok {
				chunk, _ := base64.StdEncoding.DecodeString(b)
				sent[e.Source.ID] = append(sent[e.Source.ID], chunk...)
			}
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	summary := map[string]any{}
	fpBest := 0
	var legs strings.Builder
	for id, u := range urls {
		if len(reqHeaders[id]) == 0 || !(strings.Contains(u, "/149e9513-") || strings.Contains(u, "/p.js") || strings.Contains(u, "integrity") || strings.Contains(u, "/mfc")) {
			continue
		}
		fmt.Fprintf(&legs, "== %s\n%s\n%s\n\n", u, strings.Join(reqHeaders[id], "\n"), strings.Join(headers[id], "\n"))
	}
	if err = os.WriteFile(filepath.Join(out, "kasada-legs.txt"), []byte(legs.String()), 0600); err != nil {
		return err
	}
	for id, u := range urls {
		path := u
		if i := strings.Index(path, "?"); i >= 0 {
			path = path[:i]
		}
		switch {
		case strings.HasSuffix(path, "/fp") && len(bodies[id]) > 0 && len(bodies[id]) >= fpBest:
			fpBest = len(bodies[id])
			if err = os.WriteFile(filepath.Join(out, "fp.body"), bodies[id], 0600); err != nil {
				return err
			}
			summary["fp_url"], summary["fp_headers"] = u, headers[id]
		case strings.HasSuffix(path, "/tl"):
			if err = os.WriteFile(filepath.Join(out, "tl.body"), bodies[id], 0600); err != nil {
				return err
			}
			summary["tl_url"], summary["tl_headers"], summary["tl_body"] = u, headers[id], string(bodies[id])
		}
	}
	// /tl request body: the POST line on a socket, then Content-Length bytes.
	for _, b := range sent {
		i := bytes.Index(b, []byte("/tl HTTP/1.1\r\n"))
		if i < 0 {
			continue
		}
		head := bytes.Index(b[i:], []byte("\r\n\r\n"))
		if head < 0 {
			continue
		}
		block := string(b[i : i+head])
		n := 0
		for _, line := range strings.Split(block, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				n, _ = strconv.Atoi(strings.TrimSpace(line[15:]))
			}
		}
		start := i + head + 4
		if n > 0 && start+n <= len(b) {
			if err = os.WriteFile(filepath.Join(out, "tl-request.body"), b[start:start+n], 0600); err != nil {
				return err
			}
			summary["tl_request_bytes"], summary["tl_request_headers"] = n, block
		}
	}
	encoded, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Printf("fp=%v tl=%v req=%v body=%q\n", summary["fp_url"] != nil, summary["tl_url"] != nil, summary["tl_request_bytes"], summary["tl_body"])
	return os.WriteFile(filepath.Join(out, "summary.json"), encoded, 0600)
}
