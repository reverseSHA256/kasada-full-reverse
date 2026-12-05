package vm

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// Replays String.prototype.replaceAll string-pattern cases observed in Node v24
// (testdata/livereplaceall-original.json). The live program masks the /fp path
// in location.href with replaceAll; its absence turned that /tl row into an
// error row (remaining.md §11.71).
func TestLiveReplaceAllMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livereplaceall-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Len   float64 `json:"len"`
		Cases []struct {
			S, F, Re string
			Fn       bool
			R        *string
			Out      string
		} `json:"cases"`
	}
	if err = json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	fn, err := r.StringPrototype.Get(LivePrimitive(String("replaceAll")))
	if err != nil || fn.Object == nil {
		t.Fatalf("replaceAll missing: %v", err)
	}
	// (m, p, s) => m + p, as in the original case.
	replacer, err := r.NativeFunction("", 3, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		return LivePrimitive(String(a[0].Primitive.Str + strconv.FormatFloat(a[1].Primitive.Num, 'f', -1, 64))), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range report.Cases {
		if c.Re != "" {
			continue
		}
		replacement := LiveValue{Object: replacer}
		if !c.Fn {
			replacement = LivePrimitive(String(*c.R))
		}
		got, err := fn.Object.(LiveCallable).Call(LivePrimitive(String(c.S)),
			[]LiveValue{LivePrimitive(String(c.F)), replacement})
		if err != nil {
			t.Fatalf("%q.replaceAll(%q): %v", c.S, c.F, err)
		}
		if got.Primitive.Kind != KindString || got.Primitive.Str != c.Out {
			t.Errorf("%q.replaceAll(%q) = %q, want %q", c.S, c.F, got.Primitive.Str, c.Out)
		}
	}
}
