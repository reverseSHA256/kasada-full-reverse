package vm

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical.
func TestLiveStringMethodsMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livestrings-original.json")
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
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	und := LivePrimitive(Undefined())
	method := func(name string) *LiveFunction {
		v, _ := r.StringPrototype.Get(str(name))
		f, ok := v.Object.(*LiveFunction)
		if !ok {
			t.Fatalf("String.prototype.%s missing", name)
		}
		return f
	}
	var log []string
	tagged := func(name, v string) LiveValue {
		o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		f, _ := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, name); return str(v), nil })
		_ = o.Set(str("toString"), LiveValue{Object: f})
		return LiveValue{Object: o}
	}
	wireOut := func(v LiveValue) any {
		switch {
		case v.Primitive.Kind == KindNumber && math.IsNaN(v.Primitive.Num):
			return "NaN"
		case v.Primitive.Kind == KindNumber:
			return v.Primitive.Num
		case v.Primitive.Kind == KindString:
			return v.Primitive.Str
		case v.Primitive.Kind == KindBoolean:
			return v.Primitive.Bool
		}
		return nil
	}
	call := func(name string, this LiveValue, args ...LiveValue) (LiveValue, error) {
		return method(name).Call(this, args)
	}
	must := func(v LiveValue, err error) LiveValue {
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range fixture.Cases {
		log = []string{}
		var got any
		var err error
		switch c.Name {
		case "charCodeAt:meta", "at:meta", "slice:meta":
			name := c.Name[:len(c.Name)-5]
			f := method(name)
			n, _ := f.Get(str("name"))
			l, _ := f.Get(str("length"))
			d, _, _ := r.StringPrototype.OwnProperty(str(name))
			got = []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}
		case "charCodeAt:basic":
			got = []any{wireOut(must(call("charCodeAt", str("abc"), num(0)))), wireOut(must(call("charCodeAt", str("abc"), num(2)))), wireOut(must(call("charCodeAt", str(UTF16String([]uint16{0xd83d, 0xde00})), num(1))))}
		case "charCodeAt:oob":
			got = []any{wireOut(must(call("charCodeAt", str("abc"), num(3)))), wireOut(must(call("charCodeAt", str("abc"), num(-1))))}
		case "charCodeAt:default":
			got = wireOut(must(call("charCodeAt", str("abc"))))
		case "charCodeAt:frac":
			got = []any{wireOut(must(call("charCodeAt", str("abc"), num(1.9)))), wireOut(must(call("charCodeAt", str("abc"), str("2")))), wireOut(must(call("charCodeAt", str("abc"), num(math.NaN())))), wireOut(must(call("charCodeAt", str("abc"), num(-0.5))))}
		case "charCodeAt:order":
			got = wireOut(must(call("charCodeAt", tagged("recv", "xyz"), tagged("pos", "1"))))
		case "charCodeAt:nullish":
			_, err = call("charCodeAt", LivePrimitive(Null()), num(0))
		case "charCodeAt:number-recv":
			got = wireOut(must(call("charCodeAt", num(123), num(1))))
		case "at:basic":
			v := func(args ...LiveValue) any { return wireOut(must(call("at", str("abc"), args...))) }
			isU := func(args ...LiveValue) any {
				return must(call("at", str("abc"), args...)).Primitive.Kind == KindUndefined
			}
			got = []any{v(num(0)), v(num(-1)), isU(num(5)), isU(num(-4)), v(), v(num(1.7)), v(str("-2"))}
		case "at:order":
			got = wireOut(must(call("at", tagged("recv", "xyz"), tagged("pos", "1"))))
		case "slice:basic":
			s := func(args ...LiveValue) any { return wireOut(must(call("slice", str("abcdef"), args...))) }
			got = []any{s(num(1), num(3)), s(num(-2)), s(num(2), num(-1)), s(), s(num(4), num(2)), s(num(-100), num(100)), s(num(math.NaN()), num(2)), s(num(1), und), s(num(math.Inf(1))), s(num(math.Inf(-1)), num(2))}
		case "slice:order":
			got = wireOut(must(call("slice", tagged("recv", "xyz"), tagged("pos", "1"), tagged("end", "2"))))
		case "slice:surrogate":
			v := must(call("slice", str(UTF16String([]uint16{'a', 0xd83d, 0xde00, 'b'})), num(1), num(2)))
			u := UTF16Units(v.Primitive.Str)
			got = []any{float64(len(u)), float64(u[0])}
		case "slice:symbol-arg":
			_, err = call("slice", str("abc"), LiveValue{Symbol: NewLiveSymbolWithoutDescription()})
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		gotErr := ""
		if err != nil {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("%s: %v", c.Name, err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			gotErr = n.Primitive.Str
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
		lb, _ := json.Marshal(log)
		wl, _ := json.Marshal(c.Log)
		if string(lb) != string(wl) {
			t.Errorf("%s: log %s want %s", c.Name, lb, wl)
		}
	}
}
