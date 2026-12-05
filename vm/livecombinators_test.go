package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical
// (evidence/2026-10-17/combinators/original/). Only synchronously observable
// behavior is checked; settlement jobs are queued, never run. all(5)/race(null)
// reject asynchronously (no sync throw); race.call(null) throws synchronously.
func TestLivePromiseCombinatorsMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livecombinators-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Result json.RawMessage
			Error  string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	for _, c := range fixture.Cases {
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		proto := r.PromisePrototype
		m := func(name string) *LiveFunction {
			v, _ := r.Promise.Get(str(name))
			f, ok := v.Object.(*LiveFunction)
			if !ok {
				t.Fatalf("Promise.%s missing", name)
			}
			return f
		}
		pendingP := func() LiveValue {
			exec, _ := r.NativeFunction("", 2, false, func(LiveValue, []LiveValue) (LiveValue, error) { return LivePrimitive(Undefined()), nil })
			p, _ := r.Promise.Construct([]LiveValue{{Object: exec}})
			return p
		}
		arr := func(vals ...LiveValue) LiveValue { v, _ := r.newArray(vals); return v }
		var got any
		gotErr := ""
		metaOf := func(name string) []any {
			f := m(name)
			n, _ := f.Get(str("name"))
			l, _ := f.Get(str("length"))
			d, _, _ := r.Promise.OwnProperty(str(name))
			return []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}
		}
		switch c.Name {
		case "race:meta":
			got = metaOf("race")
		case "all:meta":
			got = metaOf("all")
		case "race-returns-promise":
			q, err := m("race").Call(LiveValue{Object: r.Promise}, []LiveValue{arr(pendingP(), pendingP())})
			if err != nil {
				t.Fatal(err)
			}
			_, isP := q.Object.(*LivePromise)
			pr, _ := q.Object.(*LivePromise).GetPrototypeOf()
			got = []any{isP, pr.Object == LiveObject(proto)}
		case "all-returns-promise":
			q, err := m("all").Call(LiveValue{Object: r.Promise}, []LiveValue{arr(pendingP())})
			if err != nil {
				t.Fatal(err)
			}
			_, got = q.Object.(*LivePromise)
		case "race-empty":
			q, err := m("race").Call(LiveValue{Object: r.Promise}, []LiveValue{arr()})
			if err != nil {
				t.Fatal(err)
			}
			_, got = q.Object.(*LivePromise)
		case "all-empty":
			q, err := m("all").Call(LiveValue{Object: r.Promise}, []LiveValue{arr()})
			if err != nil {
				t.Fatal(err)
			}
			_, got = q.Object.(*LivePromise)
		case "race-receiver":
			_, err := m("race").Call(LivePrimitive(Null()), []LiveValue{arr()})
			var th *LiveThrown
			if asLiveThrown(err, &th) {
				n, _ := th.Value.Object.Get(str("name"))
				got = n.Primitive.Str
			} else if err != nil {
				t.Fatalf("Go error: %v", err)
			} else {
				got = "no-throw"
			}
		case "all-noniterable":
			q, err := m("all").Call(LiveValue{Object: r.Promise}, []LiveValue{num(5)})
			if err != nil {
				var th *LiveThrown
				if !asLiveThrown(err, &th) {
					t.Fatalf("Go error: %v", err)
				}
				t.Fatalf("all(5) must not throw synchronously")
			}
			if p, ok := q.Object.(*LivePromise); !ok || p.State != "rejected" {
				t.Fatalf("all(5) must return a rejected promise")
			}
			got = "no-throw"
		case "race-noniterable":
			q, err := m("race").Call(LiveValue{Object: r.Promise}, []LiveValue{LivePrimitive(Null())})
			if err != nil {
				t.Fatalf("race(null) must not throw synchronously: %v", err)
			}
			if p, ok := q.Object.(*LivePromise); !ok || p.State != "rejected" {
				t.Fatalf("race(null) must return a rejected promise")
			}
			got = "no-throw"
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
		}
		if c.Error == "" {
			gb, _ := json.Marshal(got)
			var w, g any
			_ = json.Unmarshal(c.Result, &w)
			_ = json.Unmarshal(gb, &g)
			wb, _ := json.Marshal(w)
			gb, _ = json.Marshal(g)
			if string(gb) != string(wb) {
				t.Errorf("%s: got %s want %s", c.Name, gb, wb)
			}
		}
	}
}
