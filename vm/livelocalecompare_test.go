package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Replays String.prototype.localeCompare cases observed in Node v24 / ICU 78
// (evidence/2026-10-25/localecompare/). The live program sorts permission
// codes with it; its absence turned those /tl rows into error rows.
func TestLiveLocaleCompareMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livelocalecompare-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Len   int `json:"len"`
		Cases []struct {
			S   string          `json:"s"`
			A   json.RawMessage `json:"a"`
			Has bool            `json:"has"`
			R   float64         `json:"r"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	fn, err := r.StringPrototype.Get(LivePrimitive(String("localeCompare")))
	if err != nil || fn.Object == nil {
		t.Fatalf("localeCompare missing: %v", err)
	}
	for _, c := range report.Cases {
		var args []LiveValue
		if c.Has {
			var v any
			_ = json.Unmarshal(c.A, &v)
			switch x := v.(type) {
			case nil:
				args = append(args, LivePrimitive(Null()))
			case string:
				args = append(args, LivePrimitive(String(x)))
			case float64:
				args = append(args, LivePrimitive(Number(x)))
			}
		}
		got, err := fn.Object.(LiveCallable).Call(LivePrimitive(String(c.S)), args)
		if err != nil {
			t.Fatalf("%q.localeCompare(%s): %v", c.S, c.A, err)
		}
		if n := got.Primitive.Num; got.Primitive.Kind != KindNumber || n != c.R {
			t.Errorf("%q.localeCompare(%s) = %v, want %v", c.S, c.A, n, c.R)
		}
	}
}
