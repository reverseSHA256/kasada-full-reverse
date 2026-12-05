package vm

import "testing"

// j-1.2.936 reader (2026-10-25): g[1] string, g[2] double, g[4] undefined,
// g[0] null, g[3]/g[5] booleans. Only the true/false order stays open.
func TestLiveResolveTagShapesUsesReturnKinds(t *testing.T) {
	shapes := [6][]string{{"null"}, {"string"}, {"double"}, {"boolean"}, {"undefined"}, {"boolean"}}
	g := []int64{36, 6, 34, 18, 40, 30}
	got, err := liveResolveTagShapes(shapes, g)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 24 {
		t.Fatalf("got %d candidates, want 24 (2 pinned + 22 fallback)", len(got))
	}
	for _, c := range got[:2] {
		if c.String != 6 || c.Double != 34 || c.Null != 36 || c.Undefined != 40 {
			t.Fatalf("pinned tags wrong: %+v", c)
		}
	}
}

// twitch j-1.2.936 reader (2026-10-26): g[3] is the
// `Object.getPrototypeOf(Object.prototype)` null arm and g[2] an opaque
// `?void ...:null` ternary that is really undefined. The winning order
// (true g[4], false g[0]) must be among the first two candidates.
func TestLiveResolveTagShapesTwitchNullSpelling(t *testing.T) {
	shapes := [6][]string{{"boolean"}, {"string", "boolean"}, {"undefined", "null"},
		{"boolean", "null"}, {"boolean"}, {"double"}}
	g := []int64{34, 10, 48, 28, 50, 38}
	got, err := liveResolveTagShapes(shapes, g)
	if err != nil {
		t.Fatal(err)
	}
	want := LiveOperandTags{String: 10, Double: 38, True: 50, False: 34, Null: 28, Undefined: 48}
	if got[0] != want && got[1] != want {
		t.Fatalf("winner not in first two: %+v %+v", got[0], got[1])
	}
}
