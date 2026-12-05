package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// pjsCDProbes boots the ORIGINAL p.js under Node with a declared minimal
// window, captures closures through the existing instrumentation, and calls
// the original cd builder (closure 10271) with declared clocks and random
// values. Go's BuildCD is run on the same inputs and compared.
func pjsCDProbes(input, out string) error {
	src, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	image, err := vm.Load(filepath.Dir(input))
	if err != nil {
		return err
	}
	derived, err := instrument(string(src), image)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	const prelude = `globalThis.window=globalThis;window.__vmResearch={steps:0,pcs:{},frames:{},entries:{},calls:[],created:[],exceptions:[],errors:[],network:[],truncated:false};
var __bootError=null,__proc=process;__proc.on("uncaughtException",function(e){__bootError=String(e)});__proc.on("unhandledRejection",function(){});delete globalThis.process;
`
	const probe = `
;setImmediate(function(){var cases=CASES,res=[];
var RealNow=Date.now,RealPerf=performance.now.bind(performance),RealRandom=Math.random;
cases.forEach(function(c){var perf=c.perf.slice(),ri=0;
 Date.now=function(){return c.now};performance.now=function(){return perf.shift()};Math.random=function(){return (c.idDigits[ri++%32]+0.5)/16};
 try{__vmResearchInvoke(46730,[]);__vmResearchInvoke(46500,[c.rst,c.st]);res.push({name:c.name,result:JSON.stringify(__vmResearchInvoke(46876,[c.spec]))})}catch(e){res.push({name:c.name,error:String(e)})}
});
Date.now=RealNow;performance.now=RealPerf;Math.random=RealRandom;
__proc.stdout.write(JSON.stringify({boot_error:__bootError,created:__vmResearch.created.length,cases:res})+"\n");__proc.exit(0)});
`
	type tcase struct {
		Name     string         `json:"name"`
		Spec     map[string]any `json:"spec"`
		D        float64        `json:"d"`
		ST       float64        `json:"st"`
		RST      float64        `json:"rst"`
		Now      float64        `json:"now"`
		Perf     []float64      `json:"perf"`
		IDDigits []int          `json:"idDigits"`
		in       vm.CDInputs
	}
	digits := func(seed int) ([]int, string) {
		d, s := make([]int, 32), ""
		for i := range d {
			d[i] = (i*7 + seed) % 16
			s += string("0123456789abcdef"[d[i]])
		}
		return d, s
	}
	var cases []tcase
	for i, c := range []struct {
		ct, ykj, zsr string
		qdw          float64
		xqn          int
		st, rst, now float64
		perf         []float64
	}{
		{"0123456789ABCDEFrest", "", "", 10, 2, 1760000000000, 1760000000137, 1760000001000, []float64{5, 5.0123456}},
		{"abcdefghijklmnopqrstuvwxyz", "optional", "suffix", 10, 2, 1760000000000, 1760000000050, 1760000002000, []float64{100.25, 101.5}},
		{"shortct", "", "", 30, 3, 1700000000000, 1700000000001, 1700000000500, []float64{0, 0.0004}},
	} {
		dg, id := digits(i)
		in := vm.CDInputs{CT: c.ct, Config: vm.WorkSpec{QDW: c.qdw, XQN: c.xqn, ZSR: c.zsr}, YKJ: c.ykj, ST: c.st, RST: c.rst, Now: c.now, PerfStart: c.perf[0], PerfEnd: c.perf[1], ID: id, CryptoEnabled: true, Method: "POST"}
		exn := "tp-v2-input" + c.ct
		if len(c.ct) > 16 {
			exn = "tp-v2-input" + c.ct[:16]
		}
		cases = append(cases, tcase{Name: fmt.Sprint("case", i), Spec: map[string]any{"exn": exn, "vxn": map[string]any{"qdw": c.qdw, "xqn": c.xqn, "zsr": c.zsr}, "ykj": c.ykj}, D: c.rst - c.st, ST: c.st, RST: c.rst, Now: c.now, Perf: c.perf, IDDigits: dg, in: in})
	}
	cj, err := json.Marshal(cases)
	if err != nil {
		return err
	}
	script := prelude + replaceOnce(probe, "CASES", string(cj)) + derived
	path := filepath.Join(out, "p.cd-probe.js")
	if err = os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", path)
	cmd.Env = append(os.Environ(), "TZ=UTC")
	raw, runErr := cmd.Output()
	if runErr != nil {
		if e, ok := runErr.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node-failed.log"), e.Stderr, 0600)
		}
		return runErr
	}
	_ = os.WriteFile(filepath.Join(out, "node.json"), raw, 0600)
	var node struct {
		BootError any `json:"boot_error"`
		Created   int `json:"created"`
		Cases     []struct{ Name, Result, Error string }
	}
	if err = json.Unmarshal(raw, &node); err != nil {
		return err
	}
	results := []map[string]any{}
	all := len(node.Cases) == len(cases)
	for i, c := range node.Cases {
		goCD, _, gerr := vm.BuildCD(context.Background(), cases[i].in)
		match := c.Error == "" && gerr == nil && c.Result == goCD
		all = all && match
		results = append(results, map[string]any{"name": c.Name, "original": c.Result, "original_error": c.Error, "go": goCD, "go_error": fmt.Sprint(gerr), "match": match})
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"source_sha256": digest(src), "boot_error": node.BootError, "closures_created": node.Created, "cases": results, "all_match": all,
		"limitation": "Original cd module: vgp reset (46730), lnu(rst, st) (46500), zfn(spec) (46876) which calls closure 10271 (cd builder) and sets st/rst, with declared Date.now/performance.now/Math.random and caller-built spec; the 404/405 wrapper, ct origin and server values are not exercised. Node with window=globalThis, not a browser."})
}

func replaceOnce(s, old, new string) string {
	return must(s, old, new)
}
