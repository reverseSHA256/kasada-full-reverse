package vm

import (
	"os"
	"testing"
)

// Since the 2026-11-17 rotation the served ips.js re-minifies its locals:
// the handler head is (n,e,a,v,i,r) and d/p/f moved too. Every handler of
// every saved delivery must still project onto a Go plan (remaining.md §11.118).
func TestLiveLayoutPlansRotatedDeliveries(t *testing.T) {
	for _, d := range []string{"dev0", "rot1117/phone", "rot1117/edge", "rot1117/mac"} {
		raw, err := os.ReadFile("../config/perf-specs/" + d + "/ips.js")
		if err != nil {
			t.Skip("saved delivery unavailable: ", d)
		}
		src := string(raw)
		derived, err := DeriveLiveDecoderProfile(src)
		if err != nil {
			t.Fatal(d, err)
		}
		p, ok := LiveEvaluatedProfile(src, derived)
		if !ok {
			t.Fatal(d, "profile not evaluated")
		}
		keys, err := BruteForceLiveDelayedKey(src, p)
		if err != nil || len(keys) != 1 {
			t.Fatal(d, keys, err)
		}
		hs, err := DecodeLiveProfileHandlers(src, keys[0], p)
		if err != nil {
			t.Fatal(d, err)
		}
		lay, err := DeriveLiveVMLayout(src, hs)
		if err != nil {
			t.Fatal(d, err)
		}
		if rotated := d != "dev0"; rotated != (len(lay.lexCanonical) == 5) {
			t.Errorf("%s: lexical renames %v", d, lay.lexCanonical)
		}
		for i, h := range hs {
			if _, ok := CompileLiveHandlerWithLayout(h, lay); !ok {
				t.Errorf("%s handler %d has no plan: %s", d, i, h)
			}
			c, err := lay.Project(h)
			if err != nil {
				t.Fatal(d, err)
			}
			back, err := lay.OriginalSource(c)
			if err != nil || back != h {
				t.Errorf("%s handler %d does not round-trip", d, i)
			}
		}
	}
}
