package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// netlogBodies writes every decoded response body in a Chrome NetLog
// (--log-net-log, --net-log-capture-mode=Everything) to <out>/<source>-<name>,
// plus index.json mapping source id to method, URL and size. NetLog is the
// no-CDP way to read what real Chrome received (remaining.md §11.69).
func netlogBodies(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var log struct {
		Constants struct {
			Types map[string]int `json:"logEventTypes"`
		} `json:"constants"`
		Events []struct {
			Type   int `json:"type"`
			Source struct {
				ID int `json:"id"`
			} `json:"source"`
			Params map[string]any `json:"params"`
		} `json:"events"`
	}
	if err = json.Unmarshal(raw, &log); err != nil {
		return err
	}
	start, bytesRead := log.Constants.Types["URL_REQUEST_START_JOB"], log.Constants.Types["URL_REQUEST_JOB_FILTERED_BYTES_READ"]
	type entry struct {
		Source int    `json:"source"`
		Method string `json:"method"`
		URL    string `json:"url"`
		Bytes  int    `json:"bytes"`
		File   string `json:"file"`
	}
	entries := map[int]*entry{}
	bodies := map[int][]byte{}
	for _, e := range log.Events {
		switch e.Type {
		case start:
			if u, ok := e.Params["url"].(string); ok {
				m, _ := e.Params["method"].(string)
				entries[e.Source.ID] = &entry{Source: e.Source.ID, Method: m, URL: u}
			}
		case bytesRead:
			if b, ok := e.Params["bytes"].(string); ok {
				chunk, decodeErr := base64.StdEncoding.DecodeString(b)
				if decodeErr == nil {
					bodies[e.Source.ID] = append(bodies[e.Source.ID], chunk...)
				}
			}
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	unsafe := regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	index := []*entry{}
	for id, body := range bodies {
		e := entries[id]
		if e == nil {
			e = &entry{Source: id}
		}
		name := unsafe.ReplaceAllString(filepath.Base(e.URL), "_")
		if len(name) > 60 {
			name = name[:60]
		}
		e.Bytes, e.File = len(body), fmt.Sprintf("%d-%s", id, name)
		if err = os.WriteFile(filepath.Join(out, e.File), body, 0600); err != nil {
			return err
		}
		index = append(index, e)
	}
	sort.Slice(index, func(i, j int) bool { return index[i].Source < index[j].Source })
	encoded, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	fmt.Printf("netlog bodies: %d\n", len(index))
	return os.WriteFile(filepath.Join(out, "index.json"), encoded, 0600)
}
