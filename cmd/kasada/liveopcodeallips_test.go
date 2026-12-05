package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveOpcodeAllIPSOriginalSources(t *testing.T, visit func(string, *vm.LiveVMLayout)) {
	t.Helper()
	raw, err := os.ReadFile("evidence/2026-10-22/opcode-catalog/all-ips/all-ips-audit.json")
	if os.IsNotExist(err) {
		t.Skip("all-ips acquisition inventory unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Artifacts []liveOpcodeIPSArtifact
		Unique    int `json:"unique_source_count"`
		Processed int
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Processed != report.Unique || report.Unique == 0 {
		t.Fatal("incomplete all-ips scan")
	}
	for _, artifact := range report.Artifacts {
		if artifact.Error != "" {
			t.Fatalf("undecoded ips source %s: %s", artifact.SHA256, artifact.Error)
		}
		raw, err := os.ReadFile(filepath.Join(artifact.Directory, "handlers.json"))
		if err != nil {
			t.Fatal(err)
		}
		var dump struct{ Handlers []string }
		if err = json.Unmarshal(raw, &dump); err != nil {
			t.Fatal(err)
		}
		source, err := os.ReadFile(artifact.Paths[0])
		if err != nil {
			t.Fatal(err)
		}
		layout, err := vm.DeriveLiveVMLayout(string(source), dump.Handlers)
		if err != nil {
			layout = nil
		} // original canonical sources need no field projection
		for _, handler := range dump.Handlers {
			visit(handler, layout)
		}
	}
}

func TestLiveAllIPSSourcePlans(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	count := 0
	liveOpcodeAllIPSOriginalSources(t, func(source string, layout *vm.LiveVMLayout) {
		plan, ok := compileLiveOpcodePlan(source, layout)
		if !ok {
			t.Fatalf("unmapped original ips handler: %s", source)
		}
		if plan.Description().SHA256 != digest([]byte(source)) {
			t.Fatal("source identity lost")
		}
		count++
	})
	t.Logf("mapped %d original handler occurrences across all saved ips sources", count)
}
