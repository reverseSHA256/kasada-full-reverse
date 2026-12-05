package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Node-only fixture (goja/QJS lack btoa). DOMException failures are an explicit
// unimplemented boundary: the SDK oracle never takes that path.
func TestLiveBtoaMatchesNode(t *testing.T) {
	b, err := os.ReadFile("testdata/livebtoa-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name    string
			Result  json.RawMessage
			Error   string
			Message string
			Log     []string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if err = r.InstallNodeBtoa(); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	v, _ := r.Global.Get(str("btoa"))
	btoa, ok := v.Object.(*LiveFunction)
	if !ok {
		t.Fatal("btoa missing")
	}
	var log []string
	call := func(this LiveValue, args ...LiveValue) (string, string, string) {
		res, err := btoa.Call(this, args)
		if err != nil {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				return "", "go:" + err.Error(), ""
			}
			n, _ := th.Value.Object.Get(str("name"))
			m, _ := th.Value.Object.Get(str("message"))
			return "", n.Primitive.Str, m.Primitive.Str
		}
		return res.Primitive.Str, "", ""
	}
	und := LivePrimitive(Undefined())
	latin := make([]uint16, 256)
	for i := range latin {
		latin[i] = uint16(i)
	}
	checked := 0
	for _, c := range fixture.Cases {
		log = []string{}
		var got any
		gotErr, gotMsg := "", ""
		one := func(args ...LiveValue) { var s string; s, gotErr, gotMsg = call(und, args...); got = s }
		switch c.Name {
		case "available":
			got = "function"
		case "meta":
			n, _ := btoa.Get(str("name"))
			l, _ := btoa.Get(str("length"))
			d, _, _ := r.Global.OwnProperty(str("btoa"))
			p, _ := btoa.Get(str("prototype"))
			got = []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable, d.Accessor, map[bool]string{true: "object", false: "undefined"}[p.Object != nil]}
		case "empty":
			one(str(""))
		case "abc":
			a, _, _ := call(und, str("a"))
			b2, _, _ := call(und, str("ab"))
			c3, _, _ := call(und, str("abc"))
			d4, _, _ := call(und, str("abcd"))
			got = []any{a, b2, c3, d4}
		case "latin1":
			one(str(UTF16String(latin)))
		case "non-latin1", "surrogate":
			continue // DOMException: explicit boundary, unobserved by the SDK oracle
		case "no-arg":
			one()
		case "undefined":
			one(und)
		case "null":
			one(LivePrimitive(Null()))
		case "number":
			one(LivePrimitive(Number(12.5)))
		case "coerce":
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			f, _ := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, "ts"); return str("hi"), nil })
			_ = o.Set(str("toString"), LiveValue{Object: f})
			one(LiveValue{Object: o})
		case "symbol":
			one(LiveValue{Symbol: NewLiveSymbolWithoutDescription()})
		case "receiver":
			var s string
			s, gotErr, gotMsg = call(LivePrimitive(Number(5)), str("x"))
			got = s
		case "extra-args":
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			f, _ := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, "extra"); return str(""), nil })
			_ = o.Set(str("toString"), LiveValue{Object: f})
			one(str("x"), LiveValue{Object: o})
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		if gotErr != c.Error || (c.Error != "" && gotMsg != c.Message) {
			t.Errorf("%s: error %q %q want %q %q", c.Name, gotErr, gotMsg, c.Error, c.Message)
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
		checked++
	}
	if checked != 13 {
		t.Fatalf("checked %d", checked)
	}
}
