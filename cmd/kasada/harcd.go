package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// harCDCheck replays every x-kpsdk-cd found in a HAR through the Go PoW
// (closure 9729 port) with that request's own x-kpsdk-ct. Only answers are
// compared; the report stores no ct/cd values, just lengths and verdicts.
// The HAR build (j-1.2.903) differs from the reversed j-1.2.522, so a
// mismatch may mean a different spec (qdw/xqn/ykj/zsr) rather than a bug.
func harCDCheck(input, out string, qdw float64, xqn int) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var h struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL     string                         `json:"url"`
					Method  string                         `json:"method"`
					Headers []struct{ Name, Value string } `json:"headers"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err = json.Unmarshal(b, &h); err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	type row struct {
		Index     int      `json:"index"`
		Endpoint  string   `json:"endpoint"`
		Method    string   `json:"method"`
		CTLen     int      `json:"ct_len"`
		IDLen     int      `json:"id_len"`
		Answers   []uint64 `json:"har_answers"`
		GoAnswers []uint64 `json:"go_answers"`
		D         float64  `json:"d"`
		RSTMinus  float64  `json:"rst_minus_st"`
		Match     bool     `json:"answers_match"`
		Error     string   `json:"error,omitempty"`
	}
	rows := []row{}
	matched := 0
	for i, e := range h.Log.Entries {
		var ct, cdText string
		for _, hd := range e.Request.Headers {
			switch strings.ToLower(hd.Name) {
			case "x-kpsdk-ct":
				ct = hd.Value
			case "x-kpsdk-cd":
				cdText = hd.Value
			}
		}
		if cdText == "" {
			continue
		}
		var cd vm.CD
		r := row{Index: i, Endpoint: filepath.Base(strings.SplitN(e.Request.URL, "?", 2)[0]), Method: e.Request.Method, CTLen: len(ct)}
		if err := json.Unmarshal([]byte(cdText), &cd); err != nil {
			r.Error = "cd parse: " + err.Error()
			rows = append(rows, r)
			continue
		}
		r.IDLen, r.Answers, r.D, r.RSTMinus = len(cd.ID), cd.Answers, cd.D, cd.RST-cd.ST
		spec := vm.WorkSpec{EXN: "tp-v2-input" + ct[:min(16, len(ct))], QDW: qdw, XQN: xqn}
		w, err := vm.EvaluateWork(context.Background(), spec, cd.WorkTime, cd.ID, 1<<22)
		if err != nil {
			r.Error = err.Error()
		} else {
			r.GoAnswers = w.Answers
			r.Match = fmt.Sprint(w.Answers) == fmt.Sprint(cd.Answers)
		}
		if r.Match {
			matched++
		}
		rows = append(rows, r)
	}
	report := map[string]any{"har_sha256": digest(b), "qdw": qdw, "xqn": xqn, "cd_requests": len(rows), "answers_matched": matched, "rows": rows,
		"limitation": "HAR is build j-1.2.903; spec qdw/xqn/ykj/zsr assumed (not captured). Header values are not stored in this report."}
	return writeJSON(filepath.Join(out, "har-cd-check.json"), report)
}

// harCDSearch brute-forces the unknown j-1.2.903 spec for each HAR cd: every
// ct seen in the HAR (request/response headers, KP_UIDz) as the exn suffix in
// three shapes, qdw 1..maxQDW, xqn fixed by answers length. Reports only which
// (shape, ct index, qdw) reproduce the answers.
func harCDSearch(input, out string, maxQDW int) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var h struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL     string                         `json:"url"`
					Headers []struct{ Name, Value string } `json:"headers"`
				} `json:"request"`
				Response struct {
					Headers []struct{ Name, Value string } `json:"headers"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err = json.Unmarshal(b, &h); err != nil {
		return err
	}
	cts := []string{}
	seen := map[string]int{}
	add := func(v string) {
		if v != "" {
			if _, ok := seen[v]; !ok {
				seen[v] = len(cts)
				cts = append(cts, v)
			}
		}
	}
	type target struct {
		entry int
		ct    string
		cd    vm.CD
	}
	targets := []target{}
	for i, e := range h.Log.Entries {
		var ct, cdText string
		for _, hd := range e.Request.Headers {
			switch strings.ToLower(hd.Name) {
			case "x-kpsdk-ct":
				ct = hd.Value
				add(hd.Value)
			case "x-kpsdk-cd":
				cdText = hd.Value
			}
		}
		for _, hd := range e.Response.Headers {
			if strings.ToLower(hd.Name) == "x-kpsdk-ct" {
				add(hd.Value)
			}
		}
		if q := strings.SplitN(e.Request.URL, "?", 2); len(q) == 2 {
			for _, kv := range strings.Split(q[1], "&") {
				if strings.HasPrefix(kv, "KP_UIDz=") {
					add(strings.TrimPrefix(kv, "KP_UIDz="))
				}
			}
		}
		if cdText != "" {
			var cd vm.CD
			if json.Unmarshal([]byte(cdText), &cd) == nil {
				targets = append(targets, target{i, ct, cd})
			}
		}
	}
	shapes := map[string]func(ct string) string{
		"tp-v2-input+ct16": func(ct string) string { return "tp-v2-input" + ct[:min(16, len(ct))] },
		"tp-v2-input+ct":   func(ct string) string { return "tp-v2-input" + ct },
		"ct16":             func(ct string) string { return ct[:min(16, len(ct))] },
		"ct":               func(ct string) string { return ct },
		"tp-v2-input":      func(string) string { return "tp-v2-input" },
	}
	hits := []map[string]any{}
	tried := 0
	for _, t := range targets {
		for name, shape := range shapes {
			for ci, ct := range cts {
				for qdw := 1; qdw <= maxQDW; qdw++ {
					tried++
					spec := vm.WorkSpec{EXN: shape(ct), QDW: float64(qdw), XQN: len(t.cd.Answers)}
					w, err := vm.EvaluateWork(context.Background(), spec, t.cd.WorkTime, t.cd.ID, 1<<16)
					if err == nil && fmt.Sprint(w.Answers) == fmt.Sprint(t.cd.Answers) {
						hits = append(hits, map[string]any{"entry": t.entry, "shape": name, "ct_index": ci, "ct_is_request_ct": ct == t.ct, "qdw": qdw, "answers": t.cd.Answers})
					}
				}
			}
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "har-cd-search.json"), map[string]any{"har_sha256": digest(b), "ct_candidates": len(cts), "cd_requests": len(targets), "combinations": tried, "hits": hits,
		"limitation": "Brute force over assumed exn shapes and qdw with ykj/zsr empty; build j-1.2.903. A hit on two short answers can be chance; no header values stored."})
}

// liveCDCheck verifies one captured request: a JSON file with {"ct","cd"}
// (the request's own x-kpsdk-ct and x-kpsdk-cd) is replayed through the Go
// PoW under several candidate specs; the report says which reproduce answers.
func liveCDCheck(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var in struct {
		CT, CD string
		CTs    []string
		YKJ    string // optional 4th seed component observed in the live build
	}
	if err = json.Unmarshal(b, &in); err != nil {
		return err
	}
	var cd vm.CD
	if err = json.Unmarshal([]byte(in.CD), &cd); err != nil {
		return err
	}
	cts := append([]string{in.CT}, in.CTs...)
	rows := []map[string]any{}
	for ci, ct := range cts {
		for _, shape := range []string{"tp-v2-input+ct16", "tp-v2-input+ct", "ct16", "ct"} {
			exn := map[string]string{"tp-v2-input+ct16": "tp-v2-input" + ct[:min(16, len(ct))], "tp-v2-input+ct": "tp-v2-input" + ct, "ct16": ct[:min(16, len(ct))], "ct": ct}[shape]
			for qdw := 1; qdw <= 64; qdw++ {
				w, err := vm.EvaluateWork(context.Background(), vm.WorkSpec{EXN: exn, QDW: float64(qdw), XQN: len(cd.Answers), YKJ: in.YKJ}, cd.WorkTime, cd.ID, 1<<16)
				if err == nil && fmt.Sprint(w.Answers) == fmt.Sprint(cd.Answers) {
					rows = append(rows, map[string]any{"ct_index": ci, "shape": shape, "qdw": qdw, "answers": w.Answers})
				}
			}
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "live-cd-check.json"), map[string]any{"answers": cd.Answers, "d": cd.D, "rst_minus_st": cd.RST - cd.ST, "hits": rows, "ct_candidates": len(cts)})
}

// liveHeaders reproduces all four request headers for one captured CDP session
// end to end in pure Go and verifies them against the capture. Input JSON:
//
//	{"version","ct","h","ykj","cd","qdw"}
//
// ct and h are the server-issued values the SDK echoes (/fp|/tl and /mfc); v is
// the static build string; cd is rebuilt by vm.BuildCD. The captured cd supplies
// the server-issued timing (workTime, st, rst, duration, id) so the emitted cd
// JSON can be compared byte for byte; only answers are computed by the Go PoW.
// A match proves the Go cd builder reconstructs the exact captured header given
// the session's server inputs. The report records header lengths and verdicts;
// full values stay in the private evidence file only.
func liveHeaders(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var in struct {
		Version, CT, H, YKJ, CD string
		QDW                     float64
	}
	if err = json.Unmarshal(b, &in); err != nil {
		return err
	}
	var cd vm.CD
	if err = json.Unmarshal([]byte(in.CD), &cd); err != nil {
		return fmt.Errorf("parse captured cd: %w", err)
	}
	if in.QDW == 0 {
		in.QDW = 10 // j-1.2.522 default; within the observed 904 acceptance band
	}
	d := cd.RST - cd.ST
	ci := vm.CDInputs{
		CT:            in.CT,
		Config:        vm.WorkSpec{QDW: in.QDW, XQN: len(cd.Answers)},
		YKJ:           in.YKJ,
		ST:            cd.ST,
		RST:           cd.RST,
		Now:           cd.WorkTime + d, // workTime = Now - d  => Now = workTime + d
		PerfStart:     0,
		PerfEnd:       cd.Duration, // duration = round((PerfEnd-PerfStart)*1000)/1000
		ID:            cd.ID,
		CryptoEnabled: true,
		Method:        "POST",
		Version:       in.Version,
	}
	headers, err := vm.BuildHeaders(context.Background(), ci, in.H)
	if err != nil {
		return err
	}
	emittedCD := headers["x-kpsdk-cd"]
	cdMatch := emittedCD == in.CD
	// Parse the emitted cd back to compare answers explicitly.
	var emitted vm.CD
	_ = json.Unmarshal([]byte(emittedCD), &emitted)
	answersMatch := fmt.Sprint(emitted.Answers) == fmt.Sprint(cd.Answers)

	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	// Private evidence: full header values (evidence dir is git-ignored).
	if err = writeJSON(filepath.Join(out, "headers.json"), headers); err != nil {
		return err
	}
	// Report: lengths and verdicts only, no secret values.
	report := map[string]any{
		"build":            in.Version,
		"qdw":              in.QDW,
		"xqn":              len(cd.Answers),
		"captured_answers": cd.Answers,
		"go_answers":       emitted.Answers,
		"answers_match":    answersMatch,
		"cd_bytes_match":   cdMatch,
		"v_value":          headers["x-kpsdk-v"],
		"ct_len":           len(headers["x-kpsdk-ct"]),
		"h_len":            len(headers["x-kpsdk-h"]),
		"cd_len":           len(emittedCD),
		"ct_origin":        "server (/fp|/tl response), echoed",
		"h_origin":         "server (/mfc response), echoed",
		"v_origin":         "static build string",
		"cd_origin":        "client-built: answers computed by Go PoW; workTime/id/st/rst/duration are session timing",
	}
	return writeJSON(filepath.Join(out, "live-headers.json"), report)
}
