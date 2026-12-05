package vm

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Fixture: Node report; Frida QJS identical on all cases, goja identical except
// too-big, which goja tries to allocate (excluded from its run only).
func TestLiveStringRepeatMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liverepeat-original.json")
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
	v, _ := r.StringPrototype.Get(str("repeat"))
	repeat, ok := v.Object.(*LiveFunction)
	if !ok {
		t.Fatal("String.prototype.repeat missing")
	}
	log := []string{}
	tagged := func(name string, method string, value LiveValue) LiveValue {
		o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		f, _ := r.NativeFunction(method, 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, name); return value, nil })
		_ = o.Set(str(method), LiveValue{Object: f})
		return LiveValue{Object: o}
	}
	call := func(this LiveValue, args ...LiveValue) (any, string) {
		res, err := repeat.Call(this, args)
		if err != nil {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("Go error: %v", err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			return nil, n.Primitive.Str
		}
		return res.Primitive.Str, ""
	}
	for _, c := range fixture.Cases {
		log = []string{}
		var got any
		gotErr := ""
		switch c.Name {
		case "meta":
			n, _ := repeat.Get(str("name"))
			l, _ := repeat.Get(str("length"))
			d, _, _ := r.StringPrototype.OwnProperty(str("repeat"))
			got = []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}
		case "basic":
			a, _ := call(str("ab"), num(3))
			b2, _ := call(str("x"), num(1))
			c3, _ := call(str("ab"), num(0))
			got = []any{a, b2, c3}
		case "empty":
			got, gotErr = call(str(""), num(5))
		case "frac":
			got, gotErr = call(str("ab"), num(2.9))
		case "string-count":
			got, gotErr = call(str("ab"), str("3"))
		case "nan":
			got, gotErr = call(str("ab"), num(math.NaN()))
		case "negative":
			got, gotErr = call(str("ab"), num(-1))
		case "infinity":
			got, gotErr = call(str("ab"), num(math.Inf(1)))
		case "too-big":
			got, gotErr = call(str("ab"), num(9e15))
		case "nullish-receiver":
			got, gotErr = call(LivePrimitive(Null()), num(2))
		case "number-receiver":
			got, gotErr = call(num(12), num(2))
		case "coerce-count":
			got, gotErr = call(str("x"), tagged("vo", "valueOf", num(3)))
		case "receiver-order":
			got, gotErr = call(tagged("recv", "toString", str("ab")), tagged("cnt", "valueOf", num(2)))
		case "symbol-count":
			got, gotErr = call(str("x"), LiveValue{Symbol: NewLiveSymbolWithoutDescription()})
		default:
			t.Fatalf("unreconstructed %s", c.Name)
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
		wl, _ := json.Marshal(c.Log)
		if string(lb) != string(wl) {
			t.Errorf("%s: log %s want %s", c.Name, lb, wl)
		}
	}
}
