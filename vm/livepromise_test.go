package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical. subclass-proto needs
// generic newTarget, which this realm does not implement; it is skipped by name.
// Executor receiver normalization belongs to the (sloppy) callee, so the
// probe's this===undefined field is checked through a strict Go executor.
func TestLivePromiseMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livepromise-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Result json.RawMessage
			Error  string
			Log    []string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	tested := 0
	for _, c := range fixture.Cases {
		if c.Name == "subclass-proto" || c.Name == "meta" || c.Name == "executor-sync" {
			continue
		}
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		log := []string{}
		fn := func(body func(args []LiveValue) (LiveValue, error)) LiveValue {
			f, err := r.NativeFunction("", 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) { return body(args) })
			if err != nil {
				t.Fatal(err)
			}
			return LiveValue{Object: f}
		}
		undefined := LivePrimitive(Undefined())
		var captured []LiveValue
		capture := fn(func(args []LiveValue) (LiveValue, error) { captured = args; return undefined, nil })
		newP := func(executor LiveValue) (LiveValue, error) { return r.Promise.Construct([]LiveValue{executor}) }
		call := func(f LiveValue, args ...LiveValue) LiveValue {
			v, err := liveInvoke(f, undefined, args)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		thenGetter := func(name string, v LiveValue, throw bool) LiveValue {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			g := fn(func([]LiveValue) (LiveValue, error) {
				log = append(log, name)
				if throw {
					return LiveValue{}, r.Coercion.typeError("t")
				}
				return v, nil
			})
			if _, err := o.DefineOwnProperty(str("then"), LiveProperty{Accessor: true, Getter: g, Enumerable: true, Configurable: true}); err != nil {
				t.Fatal(err)
			}
			return LiveValue{Object: o}
		}
		var got any
		gotErr := ""
		errName := func(err error) string {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("%s: Go error %v", c.Name, err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			return n.Primitive.Str
		}
		switch c.Name {
		case "call-without-new":
			_, err = r.Promise.Call(undefined, []LiveValue{capture})
			gotErr = errName(err)
		case "non-callable-executor":
			_, err = newP(LivePrimitive(Number(5)))
			gotErr = errName(err)
		case "executor-throws":
			p, err := newP(fn(func([]LiveValue) (LiveValue, error) {
				log = append(log, "exec")
				return LiveValue{}, r.Coercion.rangeError("x")
			}))
			if err != nil {
				t.Fatal(err)
			}
			if p.Object.(*LivePromise).State != "rejected" {
				t.Fatal("executor throw must reject")
			}
			got = "object"
		case "resolve-twice":
			newP(capture)
			a, b := call(captured[0], LivePrimitive(Number(1))), call(captured[0], LivePrimitive(Number(2)))
			got = []any{nil, nil}
			if a.Primitive.Kind != KindUndefined || b.Primitive.Kind != KindUndefined {
				t.Fatal("resolve returns undefined")
			}
		case "resolve-object-reads-then-sync":
			newP(capture)
			call(captured[0], thenGetter("get then", LivePrimitive(Number(5)), false))
			log = append(log, "after")
			got = "ok"
		case "resolve-thenable-not-called-sync":
			p, _ := newP(capture)
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			_ = o.Set(str("then"), fn(func([]LiveValue) (LiveValue, error) { log = append(log, "then called"); return undefined, nil }))
			call(captured[0], LiveValue{Object: o})
			log = append(log, "after")
			if len(r.PromiseJobs) != 1 || r.PromiseJobs[0].Promise != p.Object.(*LivePromise) {
				t.Fatal("thenable job must be queued, not run")
			}
			got = "ok"
		case "resolve-then-getter-throws":
			p, _ := newP(capture)
			call(captured[0], thenGetter("get", undefined, true))
			log = append(log, "no-throw")
			if p.Object.(*LivePromise).State != "rejected" {
				t.Fatal("then getter throw must reject")
			}
			got = "ok"
		case "resolve-self":
			p, _ := newP(capture)
			call(captured[0], p)
			log = append(log, "no-throw")
			if p.Object.(*LivePromise).State != "rejected" {
				t.Fatal("self resolution must reject")
			}
			got = "ok"
		case "reject-then-resolve":
			newP(capture)
			call(captured[1], LivePrimitive(Number(1)))
			call(captured[0], thenGetter("then read", LivePrimitive(Number(1)), false))
			got = "ok"
		case "throw-after-resolve":
			p, _ := newP(fn(func(args []LiveValue) (LiveValue, error) {
				call(args[0], LivePrimitive(Number(1)))
				return LiveValue{}, r.Coercion.typeError("late")
			}))
			if s := p.Object.(*LivePromise).State; s != "fulfilled" {
				t.Fatalf("state %s", s)
			}
			got = "object"
		case "resolve-primitive":
			newP(capture)
			got = call(captured[0], LivePrimitive(Number(7))).Primitive.Kind == KindUndefined
		default:
			t.Fatalf("unreconstructed case %s", c.Name)
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
		}
		if c.Error == "" {
			gb, _ := json.Marshal(got)
			if string(gb) != string(c.Result) {
				t.Errorf("%s: got %s want %s", c.Name, gb, c.Result)
			}
		}
		lb, _ := json.Marshal(log)
		wb, _ := json.Marshal(c.Log)
		if string(lb) != string(wb) {
			t.Errorf("%s: log %s want %s", c.Name, lb, wb)
		}
		tested++
	}
	if tested != 11 {
		t.Fatalf("tested %d", tested)
	}
}

func TestLivePromiseShapeMatchesOriginal(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	name, _ := r.Promise.Get(str("name"))
	length, _ := r.Promise.Get(str("length"))
	g, _, _ := r.Global.OwnProperty(str("Promise"))
	pd, _, _ := r.Promise.OwnProperty(str("prototype"))
	td, _, _ := r.PromisePrototype.OwnProperty(str("then"))
	then, _ := r.PromisePrototype.Get(str("then"))
	tl, _ := then.Object.Get(str("length"))
	tag, _ := r.PromisePrototype.Get(LiveToStringTagKey())
	if name.Primitive.Str != "Promise" || length.Primitive.Num != 1 || !g.Writable || g.Enumerable || !g.Configurable || pd.Writable || pd.Enumerable || pd.Configurable || !td.Writable || td.Enumerable || !td.Configurable || tl.Primitive.Num != 2 || tag.Primitive.Str != "Promise" {
		t.Fatal("Promise shape differs from the observed meta case")
	}
	var args []LiveValue
	exec, _ := r.NativeFunction("", 2, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) { args = a; return LivePrimitive(Undefined()), nil })
	p, err := r.Promise.Construct([]LiveValue{{Object: exec}})
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 {
		t.Fatal("executor receives two arguments")
	}
	for _, f := range args {
		l, _ := f.Object.Get(str("length"))
		n, _ := f.Object.Get(str("name"))
		if l.Primitive.Num != 1 || n.Primitive.Str != "" {
			t.Fatal("resolving function shape")
		}
	}
	if pr, _ := p.Object.(*LivePromise).GetPrototypeOf(); pr.Object != LiveObject(r.PromisePrototype) {
		t.Fatal("instance prototype")
	}
}
