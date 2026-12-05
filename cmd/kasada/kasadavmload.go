package main

// -mode kasada-vm-load -input <dir of saved solves> -out <dir>
//
//	VM_LOAD_N=<total runs> VM_LOAD_C=<concurrent runs>
//
// Offline load test of the VM phase exactly as kasada-serve runs it: every
// run goes through kasadaVMPayloadIsolated (fresh kasada-vm-child, the
// liveVMSlots gate) on a saved session's vm-child-spec.json, round-robin over
// every spec under -input. No network, so it measures only what is ours. It
// answers "does response time grow with load or with time": per-run wall,
// slot wait and child CPU are reported per tenth of the run, and the parent's
// goroutines, heap and open files are sampled each second, so a queue that
// keeps growing or a parent that leaks shows up as a trend, not a mean.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type kasadaVMLoadJob struct {
	Index    int     `json:"index"`
	Spec     string  `json:"spec"`
	StartS   float64 `json:"start_s"`
	WallMS   int64   `json:"wall_ms"`
	SlotMS   int64   `json:"slot_wait_ms"`
	ChildCPU int64   `json:"child_cpu_ms"`
	Bytes    int     `json:"body_bytes"`
	Error    string  `json:"error,omitempty"`
}

func kasadaVMLoad(input, out string) error {
	n, _ := strconv.Atoi(os.Getenv("VM_LOAD_N"))
	c, _ := strconv.Atoi(os.Getenv("VM_LOAD_C"))
	if n <= 0 {
		n = 60
	}
	if c <= 0 {
		c = runtime.GOMAXPROCS(0)
	}
	specs, err := filepath.Glob(filepath.Join(input, "*", "vm-child-spec.json"))
	if err != nil {
		return err
	}
	if direct := filepath.Join(input, "vm-child-spec.json"); len(specs) == 0 {
		if _, statErr := os.Stat(direct); statErr == nil {
			specs = []string{direct}
		}
	}
	if len(specs) == 0 {
		return fmt.Errorf("no */vm-child-spec.json under %s", input)
	}
	sort.Strings(specs)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	jobs := make([]kasadaVMLoadJob, n)
	began := time.Now()
	samples := []map[string]any{}
	var sampleMu sync.Mutex
	stopSampling := make(chan struct{})
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stopSampling:
				return
			case <-tick.C:
			}
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			fds := -1
			if entries, err := os.ReadDir("/dev/fd"); err == nil {
				fds = len(entries)
			}
			sampleMu.Lock()
			samples = append(samples, map[string]any{"t_s": int(time.Since(began).Seconds()),
				"goroutines": runtime.NumGoroutine(), "heap_mb": ms.HeapAlloc >> 20, "fds": fds})
			sampleMu.Unlock()
		}
	}()
	work := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				jobs[i] = kasadaVMLoadOne(i, specs[i%len(specs)], filepath.Join(out, fmt.Sprintf("run-%05d", i)), began)
			}
		}()
	}
	for i := 0; i < n; i++ {
		work <- i
	}
	close(work)
	wg.Wait()
	close(stopSampling)
	total := time.Since(began)

	windows := []map[string]any{}
	fmt.Printf("kasada-vm-load: %d runs, C=%d, %d specs, slots=%d, %.1fs total, %.1f runs/min\n",
		n, c, len(specs), cap(liveVMSlots), total.Seconds(), float64(n)/total.Minutes())
	fmt.Printf("%-8s %6s %8s %8s %8s %8s %8s %6s\n", "window", "runs", "p50ms", "p95ms", "maxms", "slotp50", "cpup50", "errs")
	for w := 0; w < 10; w++ {
		lo, hi := w*n/10, (w+1)*n/10
		if hi <= lo {
			continue
		}
		var walls, slots, cpus []int64
		errs := 0
		for _, j := range jobs[lo:hi] {
			if j.Error != "" {
				errs++
				continue
			}
			walls, slots, cpus = append(walls, j.WallMS), append(slots, j.SlotMS), append(cpus, j.ChildCPU)
		}
		row := map[string]any{"window": w, "runs": hi - lo, "errors": errs,
			"wall_p50_ms": pct(walls, 50), "wall_p95_ms": pct(walls, 95), "wall_max_ms": pct(walls, 100),
			"slot_p50_ms": pct(slots, 50), "child_cpu_p50_ms": pct(cpus, 50)}
		windows = append(windows, row)
		fmt.Printf("%-8s %6d %8d %8d %8d %8d %8d %6d\n", fmt.Sprintf("%d-%d%%", w*10, w*10+10), hi-lo,
			pct(walls, 50), pct(walls, 95), pct(walls, 100), pct(slots, 50), pct(cpus, 50), errs)
	}
	sampleMu.Lock()
	defer sampleMu.Unlock()
	if len(samples) > 0 {
		first, last := samples[0], samples[len(samples)-1]
		fmt.Printf("parent: goroutines %v -> %v, heap %vMB -> %vMB, fds %v -> %v\n",
			first["goroutines"], last["goroutines"], first["heap_mb"], last["heap_mb"], first["fds"], last["fds"])
	}
	return writeJSON(filepath.Join(out, "vm-load.json"), map[string]any{"n": n, "c": c, "specs": len(specs),
		"slots": cap(liveVMSlots), "total_s": total.Seconds(), "windows": windows, "jobs": jobs, "parent_samples": samples})
}

func kasadaVMLoadOne(index int, specPath, out string, began time.Time) kasadaVMLoadJob {
	job := kasadaVMLoadJob{Index: index, Spec: specPath, StartS: time.Since(began).Seconds()}
	fail := func(err error) kasadaVMLoadJob { job.Error = err.Error(); return job }
	raw, err := os.ReadFile(specPath)
	if err != nil {
		return fail(err)
	}
	var spec kasadaVMChildSpec
	if err = json.Unmarshal(raw, &spec); err != nil {
		return fail(err)
	}
	document, err := os.ReadFile(spec.DocumentPath)
	if err != nil {
		return fail(err)
	}
	trace, err := os.ReadFile(spec.TracePath)
	if err != nil {
		return fail(err)
	}
	fp, err := vm.ParseFPDocument(string(document))
	if err != nil {
		return fail(err)
	}
	if fp.Version == "" {
		fp.Version = spec.Version
	}
	started := time.Now()
	body, _, meta, err := kasadaVMPayloadIsolated(spec.Source, spec.PageURL, spec.ScriptURL, string(document),
		string(trace), out, spec.At, fp, spec.ParentURL, spec.FPDevice, spec.IPSTransferSize, spec.IPSDurationMS)
	job.WallMS = time.Since(started).Milliseconds()
	if err != nil {
		return fail(err)
	}
	job.Bytes = len(body)
	job.SlotMS, _ = meta["vm_slot_wait_ms"].(int64)
	job.ChildCPU, _ = meta["vm_cpu_ms"].(int64)
	return job
}

// pct is the p-th percentile (nearest rank) of xs; 0 for none.
func pct(xs []int64, p int) int64 {
	if len(xs) == 0 {
		return 0
	}
	s := append([]int64(nil), xs...)
	sort.Slice(s, func(a, b int) bool { return s[a] < s[b] })
	i := (p*len(s) + 99) / 100
	if i < 1 {
		i = 1
	}
	return s[i-1]
}
