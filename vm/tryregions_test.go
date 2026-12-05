package vm

import (
	"context"
	"reflect"
	"testing"
)

// Static facts behind remaining.md item 2: no jump leaves a finally-protected
// range, and try-state slots are written only by op34 and read only by op14,
// so op18's jump-through-finally counter (scope.P/e) is never set.
func TestFinallyRegionsInCorpus(t *testing.T) {
	r, err := NewPipeline(fixture(t)).Analyze(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	regions := FinallyRegions(r.Instructions)
	var got [][2]int
	for _, g := range regions {
		got = append(got, [2]int{g.Setup, g.Finally})
		if len(g.Escapes) != 0 {
			t.Errorf("finally %d..%d: jumps escape to %v", g.Setup, g.Finally, g.Escapes)
		}
	}
	want := [][2]int{{4476, 4524}, {11113, 11381}, {51449, 51584}, {54151, 54307}, {58866, 59108}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("regions %v, want %v", got, want)
	}
	if !reflect.DeepEqual(regions[1].Returns, []int{11227, 11282}) {
		t.Errorf("returns in 11113 region: %v", regions[1].Returns)
	}
	slots := TryStateSlots(r.Instructions)
	if len(slots) != 5 {
		t.Fatalf("try-state slots %v", slots)
	}
	for slot, users := range slots {
		if len(users.Save) != 1 || len(users.Restore) != 1 || len(users.Other) != 0 {
			t.Errorf("slot %d: %+v", slot, users)
		}
	}
}
