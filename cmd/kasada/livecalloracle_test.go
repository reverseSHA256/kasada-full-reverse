package main

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func copyCallObservation(t *testing.T, original map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err = json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLiveCallRuntimeExceptionsAreExact(t *testing.T) {
	b, err := os.ReadFile("testdata/livecall-runtime-differences.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Runtime            string
		Baseline, Observed map[string]any
	}
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 5 {
		t.Fatalf("expected the five recorded original differences, got %d", len(cases))
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s/%v/%v", c.Runtime, c.Baseline["opcode"], c.Baseline["mode"]), func(t *testing.T) {
			if _, err := liveCallRuntimeDifference(c.Runtime, c.Baseline, c.Observed); err != nil {
				t.Fatal(err)
			}
			for _, side := range []string{"baseline", "observed"} {
				original := c.Baseline
				if side == "observed" {
					original = c.Observed
				}
				// Alter and remove every field, including fields outside the labelled
				// exception. A broad opcode allowance must never pass these mutations.
				for key := range original {
					for _, remove := range []bool{false, true} {
						changed := copyCallObservation(t, original)
						if remove {
							delete(changed, key)
						} else {
							changed[key] = "unobserved mutation"
						}
						baseline, observed := c.Baseline, c.Observed
						if side == "baseline" {
							baseline = changed
						} else {
							observed = changed
						}
						if _, err := liveCallRuntimeDifference(c.Runtime, baseline, observed); err == nil {
							t.Fatalf("accepted %s mutation of %s (removed=%v)", side, key, remove)
						}
					}
				}
				added := copyCallObservation(t, original)
				added["extra_field"] = true
				baseline, observed := c.Baseline, c.Observed
				if side == "baseline" {
					baseline = added
				} else {
					observed = added
				}
				if _, err := liveCallRuntimeDifference(c.Runtime, baseline, observed); err == nil {
					t.Fatalf("accepted extra %s field", side)
				}
			}
			if _, err := liveCallRuntimeDifference("unknown-runtime", c.Baseline, c.Observed); err == nil {
				t.Fatal("accepted an unobserved runtime")
			}
		})
	}
}
