package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func coverageRun(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var trace struct {
		Steps     int                                  `json:"steps"`
		Truncated bool                                 `json:"truncated"`
		PCs       map[string]int                       `json:"pcs"`
		Entries   map[string]int                       `json:"entries"`
		Created   []struct{ PC, Entry, ID, Scope int } `json:"created"`
		Calls     []struct {
			PC, Op      int
			TargetEntry *int `json:"target_entry"`
			TargetID    *int `json:"target_id"`
			Origin      *string
		} `json:"calls"`
	}
	if err = json.Unmarshal(b, &trace); err != nil {
		return err
	}
	image, err := vm.Load("source")
	if err != nil {
		return err
	}
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		return err
	}
	byPC := map[int]vm.Instruction{}
	for _, in := range ins {
		byPC[in.PC] = in
	}
	fns := vm.RecoverFunctions(ins)
	type fnRecord struct {
		Entry            int `json:"entry"`
		Created, Invoked int
		CallSites        []int `json:"observed_call_sites"`
	}
	functions := []fnRecord{}
	created := map[int]int{}
	callSites := map[int]map[int]bool{}
	for _, c := range trace.Created {
		created[c.Entry]++
	}
	for _, c := range trace.Calls {
		if in, ok := byPC[c.PC]; !ok || in.Opcode != c.Op {
			return fmt.Errorf("trace call PC %d/op%d disagrees with original decoder", c.PC, c.Op)
		}
		if c.TargetEntry != nil {
			if callSites[*c.TargetEntry] == nil {
				callSites[*c.TargetEntry] = map[int]bool{}
			}
			callSites[*c.TargetEntry][c.PC] = true
		}
	}
	for pc := range trace.PCs {
		n, err := strconv.Atoi(pc)
		if err != nil {
			return err
		}
		if _, ok := byPC[n]; !ok {
			return fmt.Errorf("executed PC %d is not a decoded boundary", n)
		}
	}
	invoked, unobserved := []int{}, []int{}
	for _, fn := range fns {
		rec := fnRecord{Entry: fn.Entry, Created: created[fn.Entry], Invoked: trace.Entries[strconv.Itoa(fn.Entry)], CallSites: []int{}}
		if fn.Entry == 1 {
			rec.Invoked = trace.PCs["1"]
		}
		for pc := range callSites[fn.Entry] {
			rec.CallSites = append(rec.CallSites, pc)
		}
		sort.Ints(rec.CallSites)
		if rec.Invoked > 0 {
			invoked = append(invoked, fn.Entry)
		} else {
			unobserved = append(unobserved, fn.Entry)
		}
		functions = append(functions, rec)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "coverage.json"), map[string]any{"trace_sha256": digest(b), "source_sha256": image.Hashes["p.js"], "steps": trace.Steps, "truncated": trace.Truncated, "unique_instruction_pcs": len(trace.PCs), "functions": functions, "observed_entries": invoked, "unobserved_entries": unobserved, "limitations": []string{"Observed coverage applies only to this recorded scenario and window; an unobserved entry is not proven unreachable.", "Caller sites identify explicit observed VM function identities. Host callbacks and unbound/bound aliases can lack explicit bytecode call-site attribution.", "Frame/scope identities describe concrete instances, not a complete static alias analysis."}})
}
