package vm

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
)

// SDKVersion is the x-kpsdk-v value, a static string-table entry of j-1.2.522.
const SDKVersion = "j-1.2.522"

// CDInputs are the values the p.js cd path reads (static disassembly of
// j-1.2.522; see remaining.md 10-18). CT is the server-issued
// encodedClientToken, Config is state.yzv.ewm {qdw,xqn,zsr}, YKJ is
// state.yzv.ykj, ST/RST are the values lnu(rst, st) stored. Now and the two
// performance.now readings are the host clocks; ID is slot 388's output
// (32 Math.random hex digits).
type CDInputs struct {
	CT string
	// FeatureConfig is the x-kpsdk-fc value returned by /mfc and Domain is the
	// hostname of the request being protected. They select the SDK's runtime
	// configuration before the proof inputs below are evaluated. The currently
	// observed feature config does not override qdw/xqn/ykj, so Config and YKJ
	// remain the already-resolved values used by the bytecode proof.
	FeatureConfig string
	Domain        string
	Config        WorkSpec
	YKJ           string
	ST, RST       float64
	Now           float64
	PerfStart     float64
	PerfEnd       float64
	ID            string
	CryptoEnabled bool
	Method        string
	// Version is the x-kpsdk-v string for the build being reproduced. The
	// SDK reads it from its string table (static per build); empty falls back
	// to SDKVersion (j-1.2.522). The live CDP session is j-1.2.904.
	Version string
}

// CD is the x-kpsdk-cd object in p.js key order (closure 10271).
type CD struct {
	WorkTime float64  `json:"workTime"`
	ID       string   `json:"id"`
	Answers  []uint64 `json:"answers"`
	Duration float64  `json:"duration"`
	D        float64  `json:"d"`
	ST       float64  `json:"st"`
	RST      float64  `json:"rst"`
}

// BuildCD follows the bytecode: wrapper 404/405 skip GET/HEAD or a disabled
// challenge (slot 401); builder 46334 sets exn = "tp-v2-input" +
// ct.slice(0,16), vxn = config, ykj; closure 10271 computes workTime =
// Date.now() - d, runs PoW 9729(spec, workTime, id), duration =
// round((p1-p0)*1000)/1000; zfn sets st/rst. d is rst - st for one sample.
// ok is false when the SDK attaches no cd.
func BuildCD(ctx context.Context, in CDInputs) (cd string, ok bool, err error) {
	if !in.CryptoEnabled || !methodNeedsWork(in.Method) {
		return "", false, nil
	}
	if in.CT == "" {
		return "", false, fmt.Errorf("encodedClientToken (x-kpsdk-ct) is server-issued and must be supplied")
	}
	if in.FeatureConfig != "" && in.Domain == "" {
		return "", false, fmt.Errorf("domain must be supplied with x-kpsdk-fc")
	}
	if len(in.ID) != 32 {
		return "", false, fmt.Errorf("id must be 32 hex digits")
	}
	spec := in.Config
	spec.EXN = "tp-v2-input" + utf16Prefix(in.CT, 16)
	spec.YKJ = in.YKJ
	d := in.RST - in.ST
	workTime := in.Now - d
	w, err := EvaluateWork(ctx, spec, workTime, in.ID, 1<<24)
	if err != nil {
		return "", false, err
	}
	duration := math.Round((in.PerfEnd-in.PerfStart)*1000) / 1000
	b, err := json.Marshal(CD{workTime, in.ID, w.Answers, duration, d, in.ST, in.RST})
	return string(b), err == nil, err
}

func methodNeedsWork(m string) bool {
	u := []rune(m)
	for i, r := range u {
		if r >= 'a' && r <= 'z' {
			u[i] = r - 32
		}
	}
	s := string(u)
	return s != "GET" && s != "HEAD"
}

func utf16Prefix(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// BuildHeaders returns the four headers. ct and h are echoed server values
// (/fp,/tl and /mfc responses); v is static; cd is BuildCD.
func BuildHeaders(ctx context.Context, in CDInputs, h string) (map[string]string, error) {
	if in.CT == "" || h == "" {
		return nil, fmt.Errorf("x-kpsdk-ct and x-kpsdk-h are server-issued and must be supplied")
	}
	ver := in.Version
	if ver == "" {
		ver = SDKVersion
	}
	out := map[string]string{"x-kpsdk-v": ver, "x-kpsdk-ct": in.CT, "x-kpsdk-h": h}
	cd, ok, err := BuildCD(ctx, in)
	if err != nil {
		return nil, err
	}
	if ok {
		out["x-kpsdk-cd"] = cd
	}
	return out, nil
}
