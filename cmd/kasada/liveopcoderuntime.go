package main

import (
	"crypto/sha256"
	"fmt"
	"math"
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// This optional observer retains full dispatch identities, independently of
// the capped/prefix-truncated step trace. An opcode can execute several sources
// as the program changes its dispatch map; each identity remains a separate row.
type liveOpcodeRuntimeEntry struct {
	Opcode    int                       `json:"runtime_opcode"`
	Slots     []int                     `json:"pool_slots"`
	SHA256    string                    `json:"source_sha256"`
	Source    string                    `json:"source"`
	Plan      vm.LiveHandlerDescription `json:"source_plan"`
	FirstStep int                       `json:"first_step"`
	LastStep  int                       `json:"last_step"`
	Count     int                       `json:"dispatch_count"`
}

type liveOpcodeRuntimeKey struct {
	opcode int
	source string
}

type liveOpcodeRuntimeMap struct {
	slots        map[string][]int
	entries      map[liveOpcodeRuntimeKey]*liveOpcodeRuntimeEntry
	invalid      int
	observations int
	pending      []liveOpcodeRuntimePending
	current      map[int]string
	transitions  []liveOpcodeRuntimeTransition
}

type liveOpcodeRuntimeTransition struct {
	Step   int    `json:"step"`
	Opcode int    `json:"runtime_opcode"`
	SHA256 string `json:"source_sha256"`
}

type liveOpcodeRuntimePending struct {
	step     *vm.LiveKernelStep
	sequence int
}

func newLiveOpcodeRuntimeMap(handlers []string) *liveOpcodeRuntimeMap {
	m := &liveOpcodeRuntimeMap{slots: map[string][]int{}, entries: map[liveOpcodeRuntimeKey]*liveOpcodeRuntimeEntry{}, current: map[int]string{}}
	for slot, source := range handlers {
		m.slots[source] = append(m.slots[source], slot)
	}
	return m
}

// The kernel's Observe callback runs BEFORE it reads the opcode or resolves
// the handler. Retain the step until its source is populated. Reentrant lookup
// can start another step before the outer lookup finishes, so one pending
// pointer is insufficient. Source identity is final once assigned, even while
// the handler itself is still executing.
func (m *liveOpcodeRuntimeMap) begin(step *vm.LiveKernelStep, sequence int) {
	if m == nil {
		return
	}
	pending := m.pending[:0]
	blocked := false
	for _, previous := range m.pending {
		if !blocked && (previous.step.Source != "" || previous.step.LookupError != nil) {
			m.observe(previous.step, previous.sequence)
		} else {
			// Keep observation order across a reentrant lookup. Later steps
			// cannot overtake the unresolved outer dispatch.
			blocked = true
			pending = append(pending, previous)
		}
	}
	m.pending = append(pending, liveOpcodeRuntimePending{step, sequence})
}

func (m *liveOpcodeRuntimeMap) observe(step *vm.LiveKernelStep, sequence int) {
	if m == nil {
		return
	}
	m.observations++
	opcode := step.Opcode
	if opcode.Object != nil || opcode.Symbol != nil || opcode.Primitive.Kind != vm.KindNumber ||
		math.IsNaN(opcode.Primitive.Num) || math.IsInf(opcode.Primitive.Num, 0) ||
		opcode.Primitive.Num < 0 || opcode.Primitive.Num > math.MaxInt32 || math.Trunc(opcode.Primitive.Num) != opcode.Primitive.Num {
		m.invalid++
		return
	}
	key := liveOpcodeRuntimeKey{int(opcode.Primitive.Num), step.Source}
	entry := m.entries[key]
	if entry == nil {
		entry = &liveOpcodeRuntimeEntry{Opcode: key.opcode,
			Slots:  append([]int{}, m.slots[step.Source]...),
			SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(step.Source))), Source: step.Source,
			FirstStep: sequence}
		if plan, ok := vm.CompileLiveHandler(step.Source); ok {
			entry.Plan = plan.Description()
		}
		m.entries[key] = entry
	}
	entry.LastStep, entry.Count = sequence, entry.Count+1
	if previous, present := m.current[key.opcode]; !present || previous != key.source {
		m.transitions = append(m.transitions, liveOpcodeRuntimeTransition{sequence, key.opcode, entry.SHA256})
		m.current[key.opcode] = key.source
	}
}

func (m *liveOpcodeRuntimeMap) report() map[string]any {
	for _, pending := range m.pending {
		m.observe(pending.step, pending.sequence)
	}
	m.pending = nil
	entries := make([]liveOpcodeRuntimeEntry, 0, len(m.entries))
	sources := map[int]map[string]bool{}
	missing := 0
	for _, entry := range m.entries {
		entries = append(entries, *entry)
		if sources[entry.Opcode] == nil {
			sources[entry.Opcode] = map[string]bool{}
		}
		sources[entry.Opcode][entry.SHA256] = true
		if len(entry.Slots) == 0 {
			missing++
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Opcode != entries[j].Opcode {
			return entries[i].Opcode < entries[j].Opcode
		}
		return entries[i].FirstStep < entries[j].FirstStep
	})
	changed := []int{}
	for opcode, identities := range sources {
		if len(identities) > 1 {
			changed = append(changed, opcode)
		}
	}
	sort.Ints(changed)
	return map[string]any{
		"basis":        "observed full handler source at dispatch; zero-based steps; no opcode-to-pool assumption",
		"observations": m.observations, "invalid_opcode_observations": m.invalid,
		"runtime_opcode_count": len(sources), "opcodes_with_multiple_sources": changed,
		"sources_absent_from_pool": missing, "entries": entries,
		"observed_dispatch_transitions": m.transitions,
	}
}
