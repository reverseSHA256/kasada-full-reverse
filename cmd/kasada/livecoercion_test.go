package main

import "testing"

func TestCoercionNaNAllowanceOnlyChangesNaNBits(t *testing.T) {
	baseline := map[string]any{"output": map[string]any{"kind": "number", "bits": "7ff8000000000000"}, "events": []any{"store"}}
	observed := map[string]any{"output": map[string]any{"kind": "number", "bits": "7ff8000000000001"}, "events": []any{"store"}}
	if !equivalentCoercionNaN("goja.json", baseline, observed) {
		t.Fatal("missing NaN representation equivalence")
	}
	for _, side := range []string{"baseline", "observed"} {
		for _, field := range []string{"events", "extra", "output", "bits", "kind"} {
			a, b := copyCallObservation(t, baseline), copyCallObservation(t, observed)
			changed := a
			if side == "observed" {
				changed = b
			}
			if field == "bits" {
				changed["output"].(map[string]any)["bits"] = "7ff0000000000000"
			} else if field == "kind" {
				changed["output"].(map[string]any)["kind"] = "object"
			} else {
				changed[field] = "changed"
			}
			if equivalentCoercionNaN("goja.json", a, b) {
				t.Fatalf("accepted changed %s %s", side, field)
			}
		}
	}
	if equivalentCoercionNaN("unknown-runtime", baseline, observed) {
		t.Fatal("accepted an unobserved runtime")
	}
}
