package vm

import (
	"fmt"
	"math/rand"
	"testing"
)

// A dense Array must be observably identical to the same Array kept in
// ordinary slots: same results, own keys and descriptors after every random
// define / Set / delete / length / preventExtensions step.
func TestLiveArrayDenseMatchesSlots(t *testing.T) {
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	describe := func(a *LiveArray) string {
		keys, err := a.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, k := range keys {
			p, ok, err := a.OwnProperty(k)
			if err != nil || !ok {
				t.Fatalf("own key %v missing: %v", k, err)
			}
			out += fmt.Sprintf("%s=%v/%v%v%v%v;", k.Primitive.Str, p.Value.Primitive, p.Accessor, p.Writable, p.Enumerable, p.Configurable)
		}
		return out
	}
	for seed := int64(0); seed < 300; seed++ {
		r := rand.New(rand.NewSource(seed))
		dense, _ := NewLiveArray(LivePrimitive(Null()), LiveCoercion{}, 0)
		plain, _ := NewLiveArray(LivePrimitive(Null()), LiveCoercion{}, 0)
		plain.dense = false
		for step := 0; step < 120; step++ {
			index := r.Intn(12)
			if r.Intn(4) == 0 {
				index = len(dense.elems)
			}
			k := key(FormatNumber(float64(index)))
			var got, want string
			switch op := r.Intn(10); {
			case op < 5:
				v := LivePrimitive(Number(float64(r.Intn(100))))
				g, e1 := dense.Set(k, v), plain.Set(k, v)
				got, want = fmt.Sprint(g), fmt.Sprint(e1)
			case op == 5:
				p := LiveProperty{Value: LivePrimitive(Number(7)), Writable: r.Intn(2) == 0, Enumerable: r.Intn(2) == 0, Configurable: r.Intn(2) == 0}
				g, e1 := dense.DefineOwnProperty(k, p)
				w, e2 := plain.DefineOwnProperty(k, p)
				got, want = fmt.Sprint(g, e1), fmt.Sprint(w, e2)
			case op == 6:
				g, e1 := dense.Delete(k)
				w, e2 := plain.Delete(k)
				got, want = fmt.Sprint(g, e1), fmt.Sprint(w, e2)
			case op == 7:
				n := LivePrimitive(Number(float64(r.Intn(10))))
				g, e1 := dense.DefineOwnProperty(key("length"), LiveProperty{Value: n, Writable: true})
				w, e2 := plain.DefineOwnProperty(key("length"), LiveProperty{Value: n, Writable: true})
				got, want = fmt.Sprint(g, e1), fmt.Sprint(w, e2)
			case op == 8:
				if r.Intn(20) == 0 {
					dense.PreventExtensions()
					plain.PreventExtensions()
				}
			default:
				g, e1 := dense.Get(k)
				w, e2 := plain.Get(k)
				got, want = fmt.Sprint(g.Primitive, e1), fmt.Sprint(w.Primitive, e2)
			}
			if got != want {
				t.Fatalf("seed %d step %d: result %s, slots %s", seed, step, got, want)
			}
			if g, w := describe(dense), describe(plain); g != w {
				t.Fatalf("seed %d step %d:\ndense %s\nslots %s", seed, step, g, w)
			}
		}
	}
}
