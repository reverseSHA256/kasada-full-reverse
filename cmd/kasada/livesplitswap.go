package main

// Mode B of live-split-proxy: Chrome's transport and timing, our VM's rows.
//
//	LIVE_SPLIT_TL_DELAY=<dur>     hold Chrome's /tl before forwarding (timing test)
//	LIVE_SPLIT_OURS=all|a-b,...   rows (positions) taken from OUR VM's body
//
// Our VM runs on the same /fp document Chrome got, so it derives the same key
// and the same row order: Chrome's live body is decrypted and rows are swapped
// by position, then re-encrypted with Chrome's IV.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveSplitVM struct {
	dir  string
	done chan error
}

// start launches our VM replay on Chrome's doc as soon as ips.js is seen.
func (s *liveSplitVM) start(self, dir, fpURL string, fpDoc, ips, trace []byte) {
	s.dir, s.done = dir, make(chan error, 1)
	in := filepath.Join(dir, "input")
	os.MkdirAll(in, 0700)
	os.WriteFile(filepath.Join(in, "fp.body"), fpDoc, 0600)
	os.WriteFile(filepath.Join(in, "ips.js"), ips, 0600)
	os.WriteFile(filepath.Join(in, "cloudflare-trace.body"), trace, 0600)
	stub, _ := json.Marshal(map[string]any{"steps": []map[string]any{
		{"name": "page", "url": "https://www.twitch.tv/", "method": "GET", "status": 200},
		{"name": "fp", "url": fpURL, "method": "GET", "status": 429}}})
	os.WriteFile(filepath.Join(in, "solve.json"), stub, 0600)
	at := time.Now().UTC().Format(time.RFC3339Nano)
	go func() {
		cmd := exec.Command(self, "-mode", "kasada-vm-replay", "-input", in,
			"-reference", "https://k.twitchcdn.net/", "-at", at, "-out", filepath.Join(dir, "replay"))
		cmd.Env = append(os.Environ(), "LIVE_VM_CANDIDATE_CACHE=off")
		logOut, _ := os.Create(filepath.Join(dir, "replay.log"))
		cmd.Stdout, cmd.Stderr = logOut, logOut
		s.done <- cmd.Run()
		logOut.Close()
	}()
}

func liveSplitDecode(raw []byte, header http.Header) []byte {
	resp := &http.Response{Header: header, Body: io.NopCloser(bytes.NewReader(raw))}
	out, err := liveDecodeResponseBody(resp, 32<<20)
	if err != nil {
		return raw
	}
	return out
}

// swap rebuilds Chrome's /tl body with the masked rows taken from ours.
func (s *liveSplitVM) swap(chromeBody []byte, report map[string]any) ([]byte, error) {
	select {
	case err := <-s.done:
		if err != nil {
			return nil, fmt.Errorf("our VM replay failed: %v", err)
		}
	case <-time.After(60 * time.Second):
		return nil, fmt.Errorf("our VM replay timed out")
	}
	ours, err := os.ReadFile(filepath.Join(s.dir, "replay", "tl-body.bin"))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(ours[2:10], chromeBody[2:10]) {
		return nil, fmt.Errorf("identifier differs: ours %x chrome %x", ours[2:10], chromeBody[2:10])
	}
	material, err := kasadaTransplantMaterial(filepath.Join(s.dir, "replay", "vm"), chromeBody[2:10])
	if err != nil {
		return nil, err
	}
	civ, cplain, err := vm.DecryptLivePayload(material[:16], chromeBody[10:])
	if err != nil {
		return nil, err
	}
	_, oplain, err := vm.DecryptLivePayload(material[:16], ours[10:])
	if err != nil {
		return nil, err
	}
	var crow, orow []json.RawMessage
	if err = json.Unmarshal(cplain, &crow); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(oplain, &orow); err != nil {
		return nil, err
	}
	os.WriteFile(filepath.Join(s.dir, "chrome-rows.json"), cplain, 0600)
	os.WriteFile(filepath.Join(s.dir, "our-rows.json"), oplain, 0600)
	if len(crow) != len(orow) {
		return nil, fmt.Errorf("row counts differ: chrome %d ours %d", len(crow), len(orow))
	}
	inMask, err := liveSplitOursMask(os.Getenv("LIVE_SPLIT_OURS"), crow, orow)
	if err != nil {
		return nil, err
	}
	mixed, taken, differ := make([]json.RawMessage, len(crow)), 0, 0
	for i := range crow {
		mixed[i] = crow[i]
		if !bytes.Equal(crow[i], orow[i]) {
			differ++
			if inMask(i) {
				mixed[i] = orow[i]
				taken++
			}
		}
	}
	report["rows"], report["differ"], report["ours_taken"] = len(crow), differ, taken
	classes := map[string]int{}
	for i := range crow {
		if !bytes.Equal(crow[i], orow[i]) {
			classes[liveSplitClass(crow[i], orow[i])]++
		}
	}
	report["classes"] = classes
	cipher, err := vm.EncryptLivePayload(material[:16], civ, kasadaTransplantJoin(mixed))
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, chromeBody[:10]...), cipher...), nil
}

// liveSplitOursMask selects which differing rows come from our body:
// all | a-b,... (positions) | stable | random | values:<file>. "stable" and
// "random" split on LIVE_SPLIT_STABLE (a JSON list of our row values seen
// unchanged on two different documents); row positions change per document,
// values mostly do not.
func liveSplitOursMask(spec string, crow, orow []json.RawMessage) (func(int) bool, error) {
	set := func(path string) (map[string]bool, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var list []json.RawMessage
		if err = json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		m := map[string]bool{}
		for _, v := range list {
			m[string(v)] = true
		}
		return m, nil
	}
	switch {
	case spec == "stable" || spec == "random":
		stable, err := set(os.Getenv("LIVE_SPLIT_STABLE"))
		if err != nil {
			return nil, err
		}
		want := spec == "stable"
		return func(i int) bool { return stable[string(orow[i])] == want }, nil
	case len(spec) > 5 && spec[:5] == "pred:":
		want := map[string]bool{}
		for _, p := range strings.Split(spec[5:], ",") {
			want[p] = true
		}
		return func(i int) bool { return want[liveSplitClass(crow[i], orow[i])] }, nil
	case len(spec) > 7 && spec[:7] == "values:":
		chosen, err := set(spec[7:])
		if err != nil {
			return nil, err
		}
		return func(i int) bool { return chosen[string(orow[i])] }, nil
	}
	return kasadaTransplantMask(spec)
}

// liveSplitClass names a differing row by shape, so row groups can be chosen
// across sessions whose positions and random values differ.
func liveSplitClass(c, o json.RawMessage) string {
	var cv, ov []any
	if json.Unmarshal(c, &cv) != nil || json.Unmarshal(o, &ov) != nil {
		return "other"
	}
	if len(ov) == 1 {
		switch x := ov[0].(type) {
		case string:
			if regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-`).MatchString(x) {
				return "uuid"
			}
			return "str"
		case float64:
			if len(cv) == 1 {
				if y, ok := cv[0].(float64); ok {
					a, b := math.Abs(x)+1, math.Abs(y)+1
					if a/b > 3 || b/a > 3 {
						if x == 0 {
							return "numfar0"
						}
						return "numfar"
					}
					return "numnear"
				}
			}
		case []any:
			return "pair"
		}
	}
	if len(ov) >= 2 || len(cv) >= 2 {
		return "dur"
	}
	return "other"
}
