package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestFunctionRuntimeOwnPropertyVariantsAreExact(t *testing.T) {
	b, err := os.ReadFile("../../vm/testdata/livefunctions-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers          []struct{ Cases []map[string]any }
		RuntimeExceptions []struct {
			Runtime, Mode string
			ObservedOwn   []any `json:"observed_own"`
		} `json:"runtime_exceptions"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 1 || len(fixture.RuntimeExceptions) != 24 {
		t.Fatal("missing original function runtime variants")
	}
	byMode := map[string]map[string]any{}
	for _, c := range fixture.Handlers[0].Cases {
		byMode[c["mode"].(string)] = c
	}
	for _, exception := range fixture.RuntimeExceptions {
		baseline := byMode[exception.Mode]
		if baseline == nil {
			t.Fatal("missing original baseline")
		}
		observed := copyCallObservation(t, baseline)
		observed["own"] = exception.ObservedOwn
		if !equivalentFunctionOwnProperties(exception.Runtime, baseline, observed) {
			t.Fatal("rejected exact original function descriptors")
		}
		for _, side := range []string{"baseline", "observed"} {
			for key := range baseline {
				for _, remove := range []bool{false, true} {
					a, b := copyCallObservation(t, baseline), copyCallObservation(t, observed)
					changed := a
					if side == "observed" {
						changed = b
					}
					if remove {
						delete(changed, key)
					} else {
						changed[key] = "changed"
					}
					if equivalentFunctionOwnProperties(exception.Runtime, a, b) {
						t.Fatalf("accepted %s mutation of %s (removed=%v)", side, key, remove)
					}
				}
			}
			a, b := copyCallObservation(t, baseline), copyCallObservation(t, observed)
			changed := a
			if side == "observed" {
				changed = b
			}
			changed["extra"] = true
			if equivalentFunctionOwnProperties(exception.Runtime, a, b) {
				t.Fatal("accepted added field")
			}
			for index := range changed["own"].([]any) {
				a, b := copyCallObservation(t, baseline), copyCallObservation(t, observed)
				changed := a
				if side == "observed" {
					changed = b
				}
				d := changed["own"].([]any)[index].(map[string]any)
				d["writable"] = !d["writable"].(bool)
				if equivalentFunctionOwnProperties(exception.Runtime, a, b) {
					t.Fatal("accepted altered descriptor flags")
				}
			}
		}
		if equivalentFunctionOwnProperties("unknown-runtime", baseline, observed) {
			t.Fatal("accepted unknown runtime")
		}
	}
}
