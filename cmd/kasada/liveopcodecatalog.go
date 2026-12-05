package main

// A reproducible, source-preserving opcode notebook. Structural similarity to
// p.js and a source-bound execution plan are deliberately separate columns.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveOpcodeCatalogSpec struct {
	Evidence string                       `json:"evidence"`
	Pools    []liveOpcodeCatalogInputPool `json:"pools"`
	Runtime  string                       `json:"runtime,omitempty"`
	Wrappers []string                     `json:"wrappers,omitempty"`
	AllIPS   string                       `json:"all_ips,omitempty"`
}

type liveOpcodeCatalogInputPool struct {
	Name     string   `json:"name"`
	Map      string   `json:"map"`
	Source   string   `json:"source,omitempty"`
	Fixtures []string `json:"fixtures,omitempty"`
	Expected int      `json:"expected_slots,omitempty"`
}

type liveOpcodeCatalogPool struct {
	Name, Input, Report string
	Layout              map[string]string
	Entries             []liveOpcodeEntry
	Counts              map[string]int
}

func liveOpcodeCatalogBind(handlers []string, source string) (*vm.LiveVMLayout, []vm.LiveHandlerDescription, error) {
	var layout *vm.LiveVMLayout
	var err error
	if source != "" {
		layout, err = vm.DeriveLiveVMLayout(source, handlers)
		if err != nil {
			return nil, nil, err
		}
	}
	descriptions := make([]vm.LiveHandlerDescription, len(handlers))
	for slot, handler := range handlers {
		plan, ok := compileLiveOpcodePlan(handler, layout)
		if !ok {
			return nil, nil, fmt.Errorf("pool slot %d has no source-bound execution plan", slot)
		}
		d := plan.Description()
		if d.SHA256 != digest([]byte(handler)) || len(d.Operations) == 0 {
			return nil, nil, fmt.Errorf("pool slot %d lacks a complete source identity/description", slot)
		}
		descriptions[slot] = d
	}
	return layout, descriptions, nil
}

func runLiveOpcodeCatalog(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var spec liveOpcodeCatalogSpec
	if err = json.Unmarshal(raw, &spec); err != nil {
		return err
	}
	if len(spec.Pools) == 0 || spec.Evidence == "" {
		return fmt.Errorf("catalog requires pools and an evidence directory")
	}
	pools := []liveOpcodeCatalogPool{}
	seen := map[string]bool{}
	for _, item := range spec.Pools {
		if item.Name == "" || filepath.Base(item.Name) != item.Name || seen[item.Name] {
			return fmt.Errorf("invalid/duplicate pool name %q", item.Name)
		}
		seen[item.Name] = true
		if len(item.Fixtures) > 0 {
			if item.Map != "" || item.Expected <= 0 {
				return fmt.Errorf("fixture pool requires expected_slots and no map")
			}
			handlers := make([]string, item.Expected)
			provenance := map[string]string{}
			for _, path := range item.Fixtures {
				b, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				entries, err := liveOpcodeCatalogEntries(b)
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
				for _, entry := range entries {
					if entry.Slot < 0 || entry.Slot >= len(handlers) {
						return fmt.Errorf("fixture slot out of range")
					}
					if handlers[entry.Slot] != "" && handlers[entry.Slot] != entry.Source {
						return fmt.Errorf("fixture conflict at slot %d", entry.Slot)
					}
					handlers[entry.Slot] = entry.Source
				}
				provenance[path] = digest(b)
			}
			for slot, source := range handlers {
				if source == "" {
					return fmt.Errorf("fixture pool missing slot %d", slot)
				}
			}
			item.Map = filepath.Join(spec.Evidence, item.Name, "input-handlers.json")
			if err := os.MkdirAll(filepath.Dir(item.Map), 0700); err != nil {
				return err
			}
			if err := writeJSON(item.Map, map[string]any{"handlers": handlers, "fixture_sha256": provenance, "basis": "original handler source recovered by exact opcode from retained original-code differential fixtures; conflicting or missing slots rejected"}); err != nil {
				return err
			}
		}
		raw, err := os.ReadFile(item.Map)
		if err != nil {
			return err
		}
		entries, err := liveOpcodeCatalogEntries(raw)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return fmt.Errorf("empty pool %s", item.Name)
		}
		handlers := make([]string, len(entries))
		for slot, entry := range entries {
			if entry.Slot != slot || entry.Source == "" {
				return fmt.Errorf("pool %s has missing/out-of-order slot %d", item.Name, slot)
			}
			handlers[slot] = entry.Source
		}
		source := ""
		if item.Source != "" {
			b, err := os.ReadFile(item.Source)
			if err != nil {
				return err
			}
			source = string(b)
		}
		layout, _, err := liveOpcodeCatalogBind(handlers, source)
		if err != nil {
			return fmt.Errorf("%s: %w", item.Name, err)
		}
		dir := filepath.Join(spec.Evidence, item.Name)
		if err = liveOpcodeReportWithLayout(item.Map, dir, 0, handlers, layout); err != nil {
			return err
		}
		report := filepath.Join(dir, "opcode-map.json")
		b, err := os.ReadFile(report)
		if err != nil {
			return err
		}
		var current struct {
			Entries []liveOpcodeEntry
			Counts  map[string]int `json:"match_counts"`
		}
		if err = json.Unmarshal(b, &current); err != nil {
			return err
		}
		for _, entry := range current.Entries {
			if entry.Instruction == nil {
				return fmt.Errorf("pool %s slot %d has no semantic instruction mapping", item.Name, entry.Slot)
			}
		}
		pools = append(pools, liveOpcodeCatalogPool{item.Name, item.Map, report, layout.Fields(), current.Entries, current.Counts})
	}
	pjsRaw, err := os.ReadFile("source/handlers.json")
	if err != nil {
		return err
	}
	var pjs []string
	if err = json.Unmarshal(pjsRaw, &pjs); err != nil {
		return err
	}
	if len(pjs) != len(vm.PJSOpcodeNames()) {
		return fmt.Errorf("p.js opcode/source count mismatch")
	}
	var doc strings.Builder
	doc.WriteString(liveOpcodeNotebookIntroduction)
	liveOpcodeAppendTagNotes(&doc)
	if spec.AllIPS != "" {
		if err := liveOpcodeAppendAllIPS(&doc, spec.AllIPS); err != nil {
			return err
		}
	}
	doc.WriteString("\n## Coverage by captured delivery\n\nEvery row below was refreshed from the full original handler text using the current source-bound compiler. A renamed layout is bound again from that delivery's original h/D/j helpers and apply/save anchors. The generator refuses an empty description or unsupported handler. This is source-plan coverage, distinct from a proof over arbitrary JavaScript objects.\n\n| Pool | Slots with source-bound semantics | Structural p.js matches | Ambiguous p.js associations | No structural p.js association | JSON map |\n| --- | ---: | ---: | ---: | ---: | --- |\n")
	total := 0
	for _, pool := range pools {
		amb := 0
		for kind, count := range pool.Counts {
			if strings.HasPrefix(kind, "ambiguous-") {
				amb += count
			}
		}
		fmt.Fprintf(&doc, "| %s | %d/%d | %d | %d | %d | [%s](%s) |\n", pool.Name, len(pool.Entries), len(pool.Entries), len(pool.Entries)-amb-pool.Counts["none"], amb, pool.Counts["none"], pool.Name, pool.Report)
		total += len(pool.Entries)
	}
	fmt.Fprintf(&doc, "\nTotal: **%d pool-slot entries**, plus all **%d p.js handlers** below. Pool slots are local to a delivery. Repeated source bodies across deliveries are intentionally retained. The structural columns retain uncertainty rather than substituting plan labels for p.js equivalence.\n", total, len(pjs))
	doc.WriteString(liveOpcodeNotebookSemantics)
	doc.WriteString("\n## p.js: all 87 original handlers\n\nSource: `source/handlers.json`; SHA-256 `" + digest(pjsRaw) + "`. Names are from `vm.PJSOpcodeNames()`. The code blocks are the complete original bodies, including operand-reader choices and exception paths.\n")
	for op, source := range pjs {
		reading := liveOpcodePJSReading(op)
		if reading == "" {
			return fmt.Errorf("missing p.js opcode reading %d", op)
		}
		fmt.Fprintf(&doc, "\n### p.js %d — %s\n\n%s\n\n```javascript\n%s\n```\n", op, vm.PJSOpcodeNames()[op], reading, source)
	}
	if err := liveOpcodeAppendWrapperVariants(&doc, spec.Wrappers, pjs, spec.Evidence); err != nil {
		return err
	}
	for _, pool := range pools {
		fmt.Fprintf(&doc, "\n## Live pool %s: every slot\n\nInput map: [%s](%s). Fresh report: [%s](%s).\n", pool.Name, pool.Input, pool.Input, pool.Report, pool.Report)
		if len(pool.Layout) > 0 {
			keys := []string{}
			for key := range pool.Layout {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			doc.WriteString("\nHelper-bound record fields, original → canonical: ")
			for i, key := range keys {
				if i > 0 {
					doc.WriteString(", ")
				}
				fmt.Fprintf(&doc, "`%s` → `%s`", key, pool.Layout[key])
			}
			doc.WriteString(".\n")
		}
		doc.WriteString("\n| Pool slot | Source-bound operations, in order | Primitive readers | p.js structural association |\n| ---: | --- | --- | --- |\n")
		for _, entry := range pool.Entries {
			fmt.Fprintf(&doc, "| %d | %s | %s | %s |\n", entry.Slot, liveOpcodeMarkdownCell(entry.Instruction.Name), liveOpcodeMarkdownCell(strings.Join(entry.Plan.Readers, ", ")), liveOpcodeMarkdownCell(liveOpcodeAssociation(entry)))
		}
		for _, entry := range pool.Entries {
			fmt.Fprintf(&doc, "\n### %s slot %d\n\nSemantic instruction: `%s`.\n\nSource-bound operations: `%s`. Family: `%s`.\n\nStructural p.js association: %s.\n\nOriginal source SHA-256: `%s`.\n\n```javascript\n%s\n```\n", pool.Name, entry.Slot, entry.Instruction.Name, strings.Join(entry.Plan.Operations, "; "), entry.Family, liveOpcodeAssociation(entry), entry.Plan.SHA256, entry.Source)
		}
	}
	if spec.Runtime != "" {
		b, err := os.ReadFile(spec.Runtime)
		if err != nil {
			return err
		}
		var runtime struct {
			Observations int
			Invalid      int `json:"invalid_opcode_observations"`
			Missing      int `json:"sources_absent_from_pool"`
			Entries      []liveOpcodeRuntimeEntry
			Transitions  []liveOpcodeRuntimeTransition `json:"observed_dispatch_transitions"`
		}
		if err = json.Unmarshal(b, &runtime); err != nil {
			return err
		}
		if runtime.Invalid != 0 || runtime.Missing != 0 {
			return fmt.Errorf("runtime evidence has invalid/missing identities")
		}
		doc.WriteString("\n## Observed runtime dispatch identities\n\n")
		fmt.Fprintf(&doc, "Evidence: [%s](%s). %d observations. These identities belong ONLY to this saved run; step spans are not uninterrupted mapping intervals. Every observed transition is listed after the identity table.\n\n| Runtime opcode | Pool slots | First step | Last step | Dispatches | Original source SHA-256 |\n| ---: | --- | ---: | ---: | ---: | --- |\n", spec.Runtime, spec.Runtime, runtime.Observations)
		for _, entry := range runtime.Entries {
			if entry.SHA256 != digest([]byte(entry.Source)) {
				return fmt.Errorf("runtime source hash mismatch")
			}
			fmt.Fprintf(&doc, "| %d | %v | %d | %d | %d | `%s` |\n", entry.Opcode, entry.Slots, entry.FirstStep, entry.LastStep, entry.Count, entry.SHA256)
		}
		doc.WriteString("\n| Transition step | Runtime opcode | New source SHA-256 |\n| ---: | ---: | --- |\n")
		for _, change := range runtime.Transitions {
			fmt.Fprintf(&doc, "| %d | %d | `%s` |\n", change.Step, change.Opcode, change.SHA256)
		}
	}
	doc.WriteString(liveOpcodeNotebookHint)
	if err = os.WriteFile(out, []byte(doc.String()), 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(spec.Evidence, "catalog-summary.json"), map[string]any{"pool_count": len(pools), "pool_slot_entries": total, "pjs_handlers": len(pjs), "unsupported_source_plans": 0, "notebook": out, "notebook_sha256": digest([]byte(doc.String())), "limitation": "Complete source-bound plan inventory of the selected captures, not arbitrary-object equivalence, unseen-build support, or live server acceptance."})
}

func liveOpcodeCatalogEntries(raw []byte) ([]liveOpcodeEntry, error) {
	var dump struct {
		Entries  []liveOpcodeEntry
		Handlers []json.RawMessage
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		return nil, err
	}
	if len(dump.Entries) > 0 {
		return dump.Entries, nil
	}
	entries := []liveOpcodeEntry{}
	for index, raw := range dump.Handlers {
		var source string
		if err := json.Unmarshal(raw, &source); err == nil {
			entries = append(entries, liveOpcodeEntry{Slot: index, Source: source})
			continue
		}
		var handler struct {
			Opcode *int
			Source string
		}
		if err := json.Unmarshal(raw, &handler); err != nil {
			return nil, err
		}
		if handler.Opcode == nil || handler.Source == "" {
			return nil, fmt.Errorf("original handler missing opcode/source")
		}
		entries = append(entries, liveOpcodeEntry{Slot: *handler.Opcode, Source: handler.Source})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Slot < entries[j].Slot })
	return entries, nil
}

func liveOpcodeMarkdownCell(value string) string {
	return strings.NewReplacer("&", "&amp;", "|", "&#124;", "<", "&lt;", ">", "&gt;", "\n", " ").Replace(value)
}

func liveOpcodeAssociation(entry liveOpcodeEntry) string {
	if len(entry.Candidates) > 0 {
		return fmt.Sprintf("%s: candidates %v (%s); no selection", entry.Match, entry.Candidates, strings.Join(entry.CandidateNames, ", "))
	}
	if len(entry.Sequence) > 0 {
		return fmt.Sprintf("%s: %v (%s)", entry.Match, entry.Sequence, entry.SequenceOf)
	}
	if entry.PJSOpcode >= 0 {
		return fmt.Sprintf("%s: %d (%s)", entry.Match, entry.PJSOpcode, entry.PJSName)
	}
	if entry.Derived != "" {
		return entry.Match + ": " + entry.Derived
	}
	return "no structural p.js match; use the original live semantics/source"
}
