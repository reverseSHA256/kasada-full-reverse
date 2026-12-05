package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestArrayRuntimeAllowanceOnlyAcceptsExactSchedule(t *testing.T) {
	b, err := os.ReadFile("../../vm/testdata/livearrays-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers          []struct{ Cases []map[string]any }
		RuntimeExceptions []struct {
			Runtime        string
			ObservedEvents []any `json:"observed_events"`
		} `json:"runtime_exceptions"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	var baseline map[string]any
	for _, handler := range fixture.Handlers {
		for _, c := range handler.Cases {
			if c["mode"] == "length-readonly-object" {
				baseline = c
			}
		}
	}
	if baseline == nil || len(fixture.RuntimeExceptions) != 2 {
		t.Fatal("missing readonly array original observations")
	}
	for _, exception := range fixture.RuntimeExceptions {
		observed := copyCallObservation(t, baseline)
		observed["events"] = exception.ObservedEvents
		if !equivalentArrayLengthObservation(exception.Runtime, baseline, observed) {
			t.Fatal("original runtime schedule rejected")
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
					if equivalentArrayLengthObservation(exception.Runtime, a, b) {
						t.Fatalf("accepted %s change to %s (removed=%v)", side, key, remove)
					}
				}
			}
			a, b := copyCallObservation(t, baseline), copyCallObservation(t, observed)
			if side == "baseline" {
				a["extra"] = true
			} else {
				b["extra"] = true
			}
			if equivalentArrayLengthObservation(exception.Runtime, a, b) {
				t.Fatal("accepted an added field")
			}
		}
		if equivalentArrayLengthObservation("unknown-runtime", baseline, observed) {
			t.Fatal("accepted unobserved runtime")
		}
	}
}
