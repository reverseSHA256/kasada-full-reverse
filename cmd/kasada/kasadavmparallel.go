package main

// LIVE_VM_PARALLEL=<n>: try the derived decoder candidates in parallel child
// processes instead of one after another. Each child runs one candidate
// (LIVE_VM_ONLY_CANDIDATE) through the same kasadaVMPayload path. The winner is
// the lowest index that posts a /tl body, which is the answer the sequential
// loop would give. Sequential selection took 2-28 s on twitch (2026-10-26)
// against Chrome's ~2 s from /tl key time to POST; the server can see that gap
// through the body's identifier timestamp.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type kasadaVMChildSpec struct {
	Source, PageURL, ScriptURL, DocumentPath, TracePath, ParentURL, Version string
	At                                                                      time.Time
	// The fingerprint session (livedevice.go). FPFresh false = static, which
	// is also what a spec written before sessions existed decodes to.
	FPFresh bool   `json:",omitempty"`
	FPSeed  uint64 `json:",omitempty"`
	// FPDevice is the pool device (0 the Mac). A forced LIVE_FP_DEVICE wins.
	FPDevice int `json:",omitempty"`
	// This solve's own ips.js download: wire bytes and milliseconds
	// (livemobile.go liveIPSResourceEntry). Zero in a replay.
	IPSTransferSize float64 `json:",omitempty"`
	IPSDurationMS   float64 `json:",omitempty"`
}

// liveInstallSessionFromSpec applies the spec's session and records it in out.
func liveInstallSessionFromSpec(spec kasadaVMChildSpec, out string) error {
	device := spec.FPDevice
	if d, ok := liveForcedDevice(); ok {
		device = d
	}
	liveIPSTransferSize, liveIPSDurationMS = spec.IPSTransferSize, spec.IPSDurationMS
	session := liveSessionOn(spec.FPSeed, spec.FPFresh, device)
	liveApplySession(session)
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "fp-session.json"), session)
}

// kasadaVMChild is the child side: one candidate, outputs under out.
func kasadaVMChild(specPath, out string) error {
	// A VM child is one-shot and single-run: it allocates ~1.1 GB of short-lived
	// garbage and exits. The default GC pace collects it ~25 times and spends a
	// third of the run in madvise/scan. A high pace collects ~6 times and cut CPU
	// per solve 1.6 s -> 1.24 s (measured 2026-10-28). 400 rather than 900 because
	// concurrent children are gated by liveVMSlots: 900 costs 807 MB each for only
	// 5% less CPU than 400 at 527 MB, and memory pressure was part of the C=150
	// thrash.
	// The runtime samples one allocation per 512 KB by default and records its
	// whole stack; VM stacks are deep, so that was ~5% of child CPU
	// (mProf_Malloc, 2026-10-29). Off unless a heap profile was asked for.
	if os.Getenv("LIVE_VM_MEM_PROFILE") == "" {
		runtime.MemProfileRate = 0
	} else if os.Getenv("LIVE_VM_MEM_PROFILE") == "exact" {
		// Every allocation recorded: slow, but the counts are exact.
		runtime.MemProfileRate = 1
	}
	// Two threads: the VM is one goroutine and only the collector runs beside
	// it. With the default (every core) each child started up to four mark
	// workers, and fifteen children at once fought over fifteen cores.
	// Measured 2026-11-15: CPU 0.402 -> 0.388 s, RSS 194 -> 185 MB, wall
	// unchanged; 1 thread is slower in wall time. GOMAXPROCS overrides.
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(2)
	}
	// The caller can override with its own GOGC / GOMEMLIMIT.
	if os.Getenv("GOGC") == "" {
		// Collector OFF since 2026-11-17 (user: lowest CPU): the child lives
		// ~0.3 s and allocates ~340 MB in all, so it never needs to collect.
		// Measured on config/perf-specs/sso1117 (remaining.md §11.119):
		// GOGC 200 0.343 s / 180 MB, 400 0.308 / 215, 800 0.298 / 262,
		// off 0.286 / 336. GOGC=200 gives the old RAM-saving behaviour back.
		// The limit is only a guard: a run that passes it collects again
		// instead of growing without bound.
		debug.SetGCPercent(-1)
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(768 << 20)
		}
	}
	raw, err := os.ReadFile(specPath)
	if err != nil {
		return err
	}
	var spec kasadaVMChildSpec
	if err = json.Unmarshal(raw, &spec); err != nil {
		return err
	}
	document, err := os.ReadFile(spec.DocumentPath)
	if err != nil {
		return err
	}
	trace, err := os.ReadFile(spec.TracePath)
	if err != nil {
		return err
	}
	fp, err := vm.ParseFPDocument(string(document))
	if err != nil {
		return err
	}
	if fp.Version == "" {
		fp.Version = spec.Version
	}
	liveParentURL, livePageGlobals = spec.ParentURL, fp.PageGlobals
	if err = liveInstallSessionFromSpec(spec, out); err != nil {
		return err
	}
	// LIVE_VM_CHILD_REPEAT=n reruns the VM in this process first (warm-heap measurement).
	if n, _ := strconv.Atoi(os.Getenv("LIVE_VM_CHILD_REPEAT")); n > 0 {
		for i := 0; i < n; i++ {
			var ms0, ms1 runtime.MemStats
			runtime.ReadMemStats(&ms0)
			before := liveProcessCPU()
			began := time.Now()
			_, _, m, err := kasadaVMPayload(spec.Source, spec.PageURL, spec.ScriptURL, string(document), string(trace), filepath.Join(out, fmt.Sprintf("repeat-%d", i)), spec.At, fp)
			after := liveProcessCPU()
			runtime.ReadMemStats(&ms1)
			cpu := after - before
			wall := time.Since(began)
			// live = heap still reachable after a full GC: growth across
			// repeats is state one run leaves behind for the next.
			var ms2 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&ms2)
			fmt.Printf("repeat %d wall=%v cpu=%v err=%v body=%v alloc=%dMB mallocs=%d gcs=%d heapsys=%dMB live=%dMB\n", i, wall.Round(time.Millisecond), cpu.Round(time.Millisecond), err, m["body_bytes"], (ms1.TotalAlloc-ms0.TotalAlloc)>>20, ms1.Mallocs-ms0.Mallocs, ms1.NumGC-ms0.NumGC, ms1.HeapSys>>20, ms2.HeapAlloc>>20)
		}
	}
	body, headers, meta, err := kasadaVMPayload(spec.Source, spec.PageURL, spec.ScriptURL, string(document), string(trace), out, spec.At, fp)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "vm-payload.bin"), body, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "vm-payload.json"), map[string]any{"headers": headers, "meta": meta})
}

// liveRunTLCandidatesParallel runs every candidate in a child and returns the
// lowest-index winner's request, with its vm directory copied to out/vm.
func liveRunTLCandidatesParallel(out string, candidates []vm.LiveDecoderProfile, workers int,
	meta map[string]any) ([]liveCapturedXHR, *vm.LiveDecoderProfile, error) {
	specPath := filepath.Join(out, "vm-child-spec.json")
	if _, err := os.Stat(specPath); err != nil {
		return nil, nil, fmt.Errorf("parallel candidates need %s: %w", specPath, err)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		ok bool
		ms int64
	}
	results := make([]*result, len(candidates))
	var mu sync.Mutex
	done := make(chan int, len(candidates))
	slots := make(chan struct{}, workers)
	for i := range candidates {
		go func(i int) {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				done <- i
				return
			}
			defer func() { <-slots }()
			began := time.Now()
			dir := filepath.Join(out, "cand-"+strconv.Itoa(i))
			cmd := exec.CommandContext(ctx, self, "-mode", "kasada-vm-child", "-input", specPath, "-out", dir)
			cmd.Env = append(os.Environ(), "LIVE_VM_ONLY_CANDIDATE="+strconv.Itoa(i),
				"LIVE_VM_PARALLEL=", "LIVE_VM_CANDIDATE_CACHE=off")
			runErr := cmd.Run()
			_, statErr := os.Stat(filepath.Join(dir, "vm", "tl-requests.json"))
			mu.Lock()
			results[i] = &result{ok: runErr == nil && statErr == nil, ms: time.Since(began).Milliseconds()}
			mu.Unlock()
			done <- i
		}(i)
	}
	winner := -1
	finished := 0
	for finished < len(candidates) && winner < 0 {
		<-done
		finished++
		mu.Lock()
		// The lowest finished-ok index wins once every lower index is done.
		for i := range results {
			if results[i] == nil {
				break
			}
			if results[i].ok {
				winner = i
				break
			}
		}
		mu.Unlock()
	}
	cancel()
	runs := []map[string]any{}
	mu.Lock()
	for i, r := range results {
		if r != nil {
			runs = append(runs, map[string]any{"index": i, "parallel": true, "ok": r.ok, "full_ms": r.ms})
		}
	}
	mu.Unlock()
	meta["parallel_runs"], meta["parallel_workers"] = runs, workers
	if winner < 0 {
		return nil, nil, fmt.Errorf("none of the %d candidates posted /tl in parallel", len(candidates))
	}
	src := filepath.Join(out, "cand-"+strconv.Itoa(winner), "vm")
	_ = os.RemoveAll(filepath.Join(out, "vm"))
	if err = os.Rename(src, filepath.Join(out, "vm")); err != nil {
		return nil, nil, err
	}
	request, err := liveLoadCapturedTL(filepath.Join(out, "vm"))
	if err != nil {
		return nil, nil, err
	}
	return []liveCapturedXHR{request}, &candidates[winner], nil
}

// liveLoadCapturedTL reads the /tl request a VM run wrote to tl-requests.json.
func liveLoadCapturedTL(vmDir string) (liveCapturedXHR, error) {
	raw, err := os.ReadFile(filepath.Join(vmDir, "tl-requests.json"))
	if err != nil {
		return liveCapturedXHR{}, err
	}
	var saved []struct {
		Method, URL string
		Headers     map[string]string `json:"headers"`
		BodyFile    string            `json:"body_file"`
	}
	if err = json.Unmarshal(raw, &saved); err != nil {
		return liveCapturedXHR{}, err
	}
	if len(saved) != 1 {
		return liveCapturedXHR{}, fmt.Errorf("child wrote %d /tl requests", len(saved))
	}
	body, err := os.ReadFile(saved[0].BodyFile)
	if err != nil {
		body, err = os.ReadFile(filepath.Join(vmDir, filepath.Base(saved[0].BodyFile)))
		if err != nil {
			return liveCapturedXHR{}, err
		}
	}
	return liveCapturedXHR{Method: saved[0].Method, URL: saved[0].URL, Headers: saved[0].Headers, Body: body}, nil
}

// kasadaWriteVMChildSpec saves what a child needs to rerun this payload step.
func kasadaWriteVMChildSpec(out, source, pageURL, scriptURL, document, trace string, at time.Time, version string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	docPath, tracePath := filepath.Join(out, "vm-child-fp.body"), filepath.Join(out, "vm-child-trace.body")
	if err := os.WriteFile(docPath, []byte(document), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(tracePath, []byte(trace), 0600); err != nil {
		return err
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "vm-child-spec.json"), kasadaVMChildSpec{Source: abs, PageURL: pageURL,
		ScriptURL: scriptURL, DocumentPath: docPath, TracePath: tracePath, ParentURL: liveParentURL,
		Version: version, At: at, FPFresh: !liveCurrentSession.Static, FPSeed: liveCurrentSession.Seed,
		FPDevice: liveCurrentSession.Device})
}

// kasadaVMPayloadIsolated is kasadaVMPayload run in a kasada-vm-child process,
// so concurrent solves in one service process never share VM state.
// liveVMSlots bounds how many VM children run AT ONCE, independently of how
// many solves have network legs in flight. Measured 2026-10-28: a VM child
// needs ~1.1 s of CPU and ~815 MB. With the service pool at 150, 150 children
// fought over 15 cores, so that 1.1 s of work took 10-26 s of WALL clock (CPU
// per child was unchanged, 1.1-1.3 s) and ate the whole 25 s HTTP client
// budget - the next network read then died with "context deadline exceeded".
// 63 of 101 failures in the C=150 run were that, not the proxy. Gating the VMs
// to the core count keeps each child at its solo speed while the network stays
// wide. LIVE_VM_SLOTS overrides; 0 disables the gate.
var liveVMSlots = func() chan struct{} {
	n := runtime.GOMAXPROCS(0)
	if v, err := strconv.Atoi(os.Getenv("LIVE_VM_SLOTS")); err == nil {
		if v <= 0 {
			return nil
		}
		n = v
	}
	return make(chan struct{}, n)
}()

func kasadaVMPayloadIsolated(sourcePath, pageURL, scriptURL, document, traceBody, out string,
	at time.Time, fp vm.FPDocument, parentURL string, device int, ipsTransfer, ipsMS float64) ([]byte, map[string]string, map[string]any, error) {
	slotWait := time.Duration(0)
	if liveVMSlots != nil {
		queued := time.Now()
		liveVMSlots <- struct{}{}
		slotWait = time.Since(queued)
		defer func() { <-liveVMSlots }()
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return nil, nil, nil, err
	}
	docPath, tracePath := filepath.Join(out, "vm-child-fp.body"), filepath.Join(out, "vm-child-trace.body")
	if err := os.WriteFile(docPath, []byte(document), 0600); err != nil {
		return nil, nil, nil, err
	}
	if err := os.WriteFile(tracePath, []byte(traceBody), 0600); err != nil {
		return nil, nil, nil, err
	}
	abs, err := filepath.Abs(sourcePath)
	if err != nil {
		return nil, nil, nil, err
	}
	// Each isolated run is one solve, so it gets its own session.
	seed, fresh, err := liveSessionChoice()
	if err != nil {
		return nil, nil, nil, err
	}
	specPath := filepath.Join(out, "vm-child-spec.json")
	if err = writeJSON(specPath, kasadaVMChildSpec{Source: abs, PageURL: pageURL, ScriptURL: scriptURL,
		DocumentPath: docPath, TracePath: tracePath, ParentURL: parentURL, Version: fp.Version, At: at,
		FPFresh: fresh, FPSeed: seed, FPDevice: device, IPSTransferSize: ipsTransfer, IPSDurationMS: ipsMS}); err != nil {
		return nil, nil, nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, nil, nil, err
	}
	cmd := exec.Command(self, "-mode", "kasada-vm-child", "-input", specPath, "-out", out)
	cmd.Env = append(os.Environ(), "LIVE_VM_PARALLEL=", "LIVE_VM_ONLY_CANDIDATE=")
	logFile, _ := os.Create(filepath.Join(out, "vm-child.log"))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	runErr := cmd.Run()
	logFile.Close()
	var result struct {
		Headers map[string]string `json:"headers"`
		Meta    map[string]any    `json:"meta"`
	}
	raw, readErr := os.ReadFile(filepath.Join(out, "vm-payload.json"))
	if readErr != nil {
		return nil, nil, nil, fmt.Errorf("isolated VM produced no payload (%v): %w", runErr, readErr)
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		return nil, nil, nil, err
	}
	body, err := os.ReadFile(filepath.Join(out, "vm-payload.bin"))
	if err != nil {
		return nil, nil, nil, err
	}
	if result.Meta == nil {
		result.Meta = map[string]any{}
	}
	result.Meta["isolated_process"] = true
	result.Meta["vm_slot_wait_ms"] = slotWait.Milliseconds()
	if cmd.ProcessState != nil {
		result.Meta["vm_cpu_ms"] = (cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()).Milliseconds()
	}
	return body, result.Headers, result.Meta, nil
}
