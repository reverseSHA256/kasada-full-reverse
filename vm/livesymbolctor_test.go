package vm

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Fixture: Node report; goja/Frida QJS identical.
func TestLiveSymbolConstructorMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livesymbol-original.json")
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
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	sv, _ := r.Global.Get(str("Symbol"))
	sym := sv.Object.(*LiveFunction)
	desc := func(o interface {
		OwnProperty(LiveValue) (LiveProperty, bool, error)
	}, k string) any {
		d, ok, _ := o.OwnProperty(str(k))
		if !ok {
			return nil
		}
		typ := "object"
		if d.Value.Symbol != nil {
			typ = "symbol"
		} else if liveIsCallable(d.Value) {
			typ = "function"
		}
		return []any{typ, d.Writable, d.Enumerable, d.Configurable}
	}
	call := func(args ...LiveValue) (LiveValue, error) { return sym.Call(LivePrimitive(Undefined()), args) }
	description := func(v LiveValue) any {
		if !v.Symbol.HasDescription() {
			return nil
		}
		return v.Symbol.Description()
	}
	thrown := func(err error) string {
		var e *LiveThrown
		if !errors.As(err, &e) {
			t.Fatalf("expected JS throw, got %v", err)
		}
		n, _ := e.Value.Object.Get(str("name"))
		return n.Primitive.Str
	}
	for _, c := range fixture.Cases {
		var got any
		gotErr := ""
		switch c.Name {
		case "global-desc":
			got = desc(r.Global, "Symbol")
		case "meta":
			name, _ := sym.Get(str("name"))
			length, _ := sym.Get(str("length"))
			proto, _ := sym.Get(str("prototype"))
			ctor, _ := r.SymbolPrototype.Get(str("constructor"))
			got = []any{name.Primitive.Str, length.Primitive.Num, "object", proto.Object == LiveObject(r.SymbolPrototype), desc(sym, "prototype"), ctor.Object == LiveObject(sym)}
		case "well-known":
			out := map[string]any{}
			for _, k := range []string{"asyncIterator", "hasInstance", "isConcatSpreadable", "iterator", "match", "matchAll", "replace", "search", "species", "split", "toPrimitive", "toStringTag", "unscopables"} {
				v, _ := sym.Get(str(k))
				out[k] = []any{desc(sym, k), v.Symbol.Description()}
			}
			got = out
		case "iterator-identity":
			it, _ := r.ArrayPrototype.Get(LiveIteratorKey())
			values, _ := r.ArrayPrototype.Get(str("values"))
			got = it.Object != nil && it.Object == values.Object
		case "call-no-arg":
			v, _ := call()
			got = []any{"symbol", description(v) == nil}
		case "call-desc":
			v, _ := call(str("x"))
			got = description(v)
		case "call-undefined":
			v, _ := call(LivePrimitive(Undefined()))
			got = description(v) == nil
		case "call-coerce":
			log := []string{}
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			ts, _ := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, "ts"); return str("q"), nil })
			_ = o.Set(str("toString"), LiveValue{Object: ts})
			v, _ := call(LiveValue{Object: o})
			got = []any{description(v), log}
		case "call-symbol-desc":
			_, err = call(LiveValue{Symbol: NewLiveSymbol("a")})
			gotErr = thrown(err)
		case "unique":
			a, _ := call(str("a"))
			b, _ := call(str("a"))
			got = a.Symbol == b.Symbol
		case "new":
			_, err = sym.Construct(nil)
			gotErr = thrown(err)
		case "for-same":
			f, _ := sym.Get(str("for"))
			a, _ := liveInvoke(f, sv, []LiveValue{str("k")})
			b, _ := liveInvoke(f, sv, []LiveValue{str("k")})
			got = a.Symbol == b.Symbol
		case "keyFor":
			f, _ := sym.Get(str("for"))
			kf, _ := sym.Get(str("keyFor"))
			a, _ := liveInvoke(f, sv, []LiveValue{str("k")})
			k1, _ := liveInvoke(kf, sv, []LiveValue{a})
			plain, _ := call(str("k"))
			k2, _ := liveInvoke(kf, sv, []LiveValue{plain})
			got = []any{k1.Primitive.Str, k2.Primitive.Kind == KindUndefined}
		case "keyFor-nonsymbol":
			kf, _ := sym.Get(str("keyFor"))
			_, err = liveInvoke(kf, sv, []LiveValue{str("k")})
			gotErr = thrown(err)
		default:
			t.Fatalf("unreconstructed case %s", c.Name)
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
			continue
		}
		if c.Error != "" {
			continue
		}
		gb, _ := json.Marshal(got)
		var a, w any
		_ = json.Unmarshal(gb, &a)
		_ = json.Unmarshal(c.Result, &w)
		ab, _ := json.Marshal(a)
		wb, _ := json.Marshal(w)
		if string(ab) != string(wb) {
			t.Errorf("%s: got %s want %s", c.Name, ab, wb)
		}
	}
}

func TestLiveGlobalThisMatchesOriginal(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := r.Global.OwnProperty(LivePrimitive(String("globalThis")))
	if err != nil || !ok || d.Accessor || d.Value.Object != LiveObject(r.Global) || !d.Writable || d.Enumerable || !d.Configurable {
		t.Fatalf("globalThis %+v", d)
	}
}
