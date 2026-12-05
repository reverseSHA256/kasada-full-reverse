package vm

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Build 904 composes two new effect step sequences out of already established
// steps. The ORIGINAL 904 handlers were run in Node (baseline) and goja over
// the same ten host modes; Go must reproduce every event, output, abrupt
// completion and resulting scope state.
func TestLive904EffectsMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveeffects904-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Build             string           `json:"build"`
		Baseline          string           `json:"baseline"`
		EngineDifferences []map[string]any `json:"engine_differences"`
		Handlers          []struct {
			Opcode        int                 `json:"opcode"`
			Source        string              `json:"source"`
			InputSequence string              `json:"input_sequence"`
			Cases         []effectObservation `json:"cases"`
		} `json:"handlers"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Build != "j-1.2.904" || fixture.Baseline != "node" {
		t.Fatalf("unexpected fixture provenance %q/%q", fixture.Build, fixture.Baseline)
	}
	if len(fixture.Handlers) != 2 {
		t.Fatalf("expected 2 new 904 effect handlers, got %d", len(fixture.Handlers))
	}
	cases := 0
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveEffects(h.Source)
		if !ok {
			t.Fatalf("904 effect handler %d does not compile", h.Opcode)
		}
		if len(h.Cases) != len(liveEffectTestModes) {
			t.Fatalf("handler %d has %d cases, want %d", h.Opcode, len(h.Cases), len(liveEffectTestModes))
		}
		for _, want := range h.Cases {
			got := executeEffectFixture(h.Opcode, h.InputSequence, want.Mode, plan)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("904 handler %d mode %q:\n go  %+v\n orig %+v", h.Opcode, want.Mode, got, want)
			}
			cases++
		}
	}
	if cases != 20 {
		t.Fatalf("compared %d cases, want 20", cases)
	}
	// Record, rather than hide, any engine disagreement behind the baseline.
	if len(fixture.EngineDifferences) != 0 {
		t.Logf("retained %d Node/goja differences", len(fixture.EngineDifferences))
	}
}

var liveEffectTestModes = []string{
	"normal", "missing", "shadow-undefined", "inherited-undefined", "get-throw",
	"set-throw", "array-throw", "setter-mutates-scope", "reader-replaces-array", "getter-replaces-array",
}
