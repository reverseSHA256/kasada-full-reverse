package vm

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Fixture: Node report; goja/Frida QJS identical. Proxy cases are unreachable
// in this realm (no Proxy objects) and are skipped explicitly by name.
func TestLiveArrayIsArrayMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveisarray-original.json")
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
	unreachable := map[string]bool{"proxy-array": true, "proxy-object": true, "revoked": true, "arguments": true, "typed": true}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	isArrayV, _ := r.Array.Get(str("isArray"))
	isArray := isArrayV.Object.(*LiveFunction)
	arr := func(n uint32) *LiveArray {
		a, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, n)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	obj := func(proto LiveValue) LiveValue {
		o, _ := NewLiveOrdinaryObject(proto, r.Coercion)
		return LiveValue{Object: o}
	}
	one := func(v LiveValue) string {
		got, err := isArray.Call(LivePrimitive(Undefined()), []LiveValue{v})
		if err != nil {
			t.Fatal(err)
		}
		if got.Primitive.Bool {
			return "true"
		}
		return "false"
	}
	tested := 0
	for _, c := range fixture.Cases {
		if unreachable[c.Name] {
			continue
		}
		var got string
		switch c.Name {
		case "meta":
			name, _ := isArray.Get(str("name"))
			length, _ := isArray.Get(str("length"))
			d, _, _ := r.Array.OwnProperty(str("isArray"))
			proto, _ := isArray.Get(str("prototype"))
			b, _ := json.Marshal([]any{name.Primitive.Str, length.Primitive.Num, d.Writable, d.Enumerable, d.Configurable, map[bool]string{true: "undefined", false: "object"}[proto.Object == nil]})
			got = string(b)
		case "array", "new-Array":
			got = one(LiveValue{Object: arr(3)})
		case "sparse":
			got = one(LiveValue{Object: arr(5)})
		case "no-arg":
			v, _ := isArray.Call(LivePrimitive(Undefined()), nil)
			got = map[bool]string{true: "true", false: "false"}[v.Primitive.Bool]
		case "primitives":
			got = "[" + one(LivePrimitive(Number(1))) + "," + one(str("a")) + "," + one(LivePrimitive(Null())) + "," + one(LivePrimitive(Undefined())) + "," + one(LivePrimitive(Bool(true))) + "]"
		case "array-like":
			got = one(obj(LiveValue{Object: r.ObjectPrototype}))
		case "proto-array", "setproto-object-to-array":
			got = one(obj(LiveValue{Object: r.ArrayPrototype}))
		case "Array.prototype":
			got = one(LiveValue{Object: r.ArrayPrototype})
		case "array-with-proto-null":
			a := arr(0)
			if _, err := a.SetPrototypeOf(LivePrimitive(Null())); err != nil {
				t.Fatal(err)
			}
			got = one(LiveValue{Object: a})
		case "frozen":
			a := arr(1)
			a.PreventExtensions()
			got = one(LiveValue{Object: a})
		case "receiver-ignored":
			v, _ := isArray.Call(LivePrimitive(Number(5)), []LiveValue{{Object: arr(0)}})
			got = map[bool]string{true: "true", false: "false"}[v.Primitive.Bool]
		case "not-constructor":
			_, err := isArray.Construct([]LiveValue{{Object: arr(0)}})
			var thrown *LiveThrown
			if !errors.As(err, &thrown) || c.Error != "TypeError" {
				t.Fatalf("construct %v", err)
			}
			tested++
			continue
		default:
			t.Fatalf("unreconstructed case %s", c.Name)
		}
		if got != string(c.Result) {
			t.Errorf("%s: got %s want %s", c.Name, got, c.Result)
		}
		tested++
	}
	if tested != 14 {
		t.Fatalf("tested %d cases", tested)
	}
}
