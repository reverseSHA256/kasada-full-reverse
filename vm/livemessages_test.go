package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Node/V8 wording for nullish property access (the Chrome target's engine).
func TestLiveNullishAccessMessagesMatchNode(t *testing.T) {
	b, err := os.ReadFile("testdata/livemessages-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct{ Name, Message string }
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	u, n := LivePrimitive(Undefined()), LivePrimitive(Null())
	obj, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	cases := map[string]func() error{
		"get-undefined-string":       func() error { _, e := r.GetProperty(u, str("origin")); return e },
		"get-null-string":            func() error { _, e := r.GetProperty(n, str("origin")); return e },
		"get-undefined-number":       func() error { _, e := r.GetProperty(u, LivePrimitive(Number(3))); return e },
		"get-undefined-symbol":       func() error { _, e := r.GetProperty(u, LiveValue{Symbol: NewLiveSymbol("q")}); return e },
		"get-undefined-empty-symbol": func() error { _, e := r.GetProperty(u, LiveValue{Symbol: NewLiveSymbolWithoutDescription()}); return e },
		"get-undefined-object-key":   func() error { _, e := r.GetProperty(u, LiveValue{Object: obj}); return e },
		"set-undefined":              func() error { return r.SetProperty(u, str("origin"), LivePrimitive(Number(1))) },
		"set-null":                   func() error { return r.SetProperty(n, str("origin"), LivePrimitive(Number(1))) },
	}
	checked := 0
	for _, c := range fixture.Cases {
		f, ok := cases[c.Name]
		if !ok {
			continue // call/in wording is not part of this property path
		}
		var th *LiveThrown
		if err := f(); !asLiveThrown(err, &th) {
			t.Fatalf("%s: %v", c.Name, err)
		} else if m, _ := th.Value.Object.Get(str("message")); m.Primitive.Str != c.Message {
			t.Errorf("%s: %q want %q", c.Name, m.Primitive.Str, c.Message)
		}
		checked++
	}
	if checked != len(cases) {
		t.Fatalf("checked %d", checked)
	}
}

// Node v24 with Error.stackTraceLimit=0 (stack-node*.json observations).
func TestLiveV8HeaderStackMatchesNode(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if err = r.EnableV8HeaderStack(); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	thrown := func(err error) LiveValue {
		var th *LiveThrown
		if !asLiveThrown(err, &th) {
			t.Fatal(err)
		}
		return th.Value
	}
	e := thrown(r.liveV8NullishAccess(LivePrimitive(Undefined()), str("origin"), false))
	keys, _ := e.Object.(*LiveErrorObject).OrdinaryOwnKeys()
	if len(keys) != 2 || keys[0].Primitive.Str != "stack" || keys[1].Primitive.Str != "message" {
		t.Fatalf("own keys %v", keys)
	}
	d, _, _ := e.Object.(*LiveErrorObject).OwnProperty(str("stack"))
	if !d.Accessor || d.Enumerable || !d.Configurable {
		t.Fatalf("stack descriptor %+v", d)
	}
	gl, _ := d.Getter.Object.Get(str("length"))
	sl, _ := d.Setter.Object.Get(str("length"))
	if gl.Primitive.Num != 0 || sl.Primitive.Num != 1 {
		t.Fatal("getter/setter lengths")
	}
	s, _ := e.Object.Get(str("stack"))
	if s.Primitive.Str != "TypeError: Cannot read properties of undefined (reading 'origin')" {
		t.Fatalf("stack %q", s.Primitive.Str)
	}
	// cached-after-read
	_ = e.Object.Set(str("message"), str("b"))
	if s, _ = e.Object.Get(str("stack")); s.Primitive.Str != "TypeError: Cannot read properties of undefined (reading 'origin')" {
		t.Fatal("stack must be cached after first read")
	}
	// lazy: name change before first read
	f := thrown(r.Coercion.typeError("a"))
	_ = f.Object.Set(str("name"), str("X"))
	if s, _ = f.Object.Get(str("stack")); s.Primitive.Str != "X: a" {
		t.Fatalf("lazy header %q", s.Primitive.Str)
	}
	// set replaces value, accessor kept
	g := thrown(r.Coercion.typeError("a"))
	_ = g.Object.Set(str("stack"), str("custom"))
	if s, _ = g.Object.Get(str("stack")); s.Primitive.Str != "custom" {
		t.Fatal("stack set")
	}
	// shared getter identity
	d2, _, _ := g.Object.(*LiveErrorObject).OwnProperty(str("stack"))
	if d2.Getter.Object != d.Getter.Object {
		t.Fatal("stack getter must be shared")
	}
	// empty message
	w, err := r.Error.Construct(nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ = w.Object.Get(str("stack")); s.Primitive.Str != "Error" {
		t.Fatalf("empty %q", s.Primitive.Str)
	}
}
