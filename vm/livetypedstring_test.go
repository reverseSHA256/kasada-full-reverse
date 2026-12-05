package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// The 904 program stringifies a Uint8Array of fingerprint bytes. These are the
// results the ORIGINAL engines produce; Node is the baseline and goja agreed.
func TestLiveTypedArrayStringifyMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livetypedstring-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Baseline string `json:"baseline"`
		Results  []struct {
			Name   string `json:"name"`
			Error  string `json:"error"`
			Result *struct {
				Kind   string          `json:"kind"`
				Text   string          `json:"text"`
				Record json.RawMessage `json:"record"`
			} `json:"result"`
		} `json:"results"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Baseline != "node" || len(fixture.Results) < 20 {
		t.Fatalf("unexpected fixture: %q with %d results", fixture.Baseline, len(fixture.Results))
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	bytes := func(values ...float64) LiveValue {
		items := []LiveValue{}
		for _, v := range values {
			items = append(items, num(v))
		}
		array, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range items {
			if err = array.Set(str(itoa(i)), v); err != nil {
				t.Fatal(err)
			}
		}
		out, err := r.constructUint8([]LiveValue{{Object: array}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	zeros := func(n float64) LiveValue {
		out, err := r.constructUint8([]LiveValue{num(n)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	typedProto := LiveValue{Object: r.TypedArrayPrototype}
	call := func(target LiveValue, name string, this LiveValue, args ...LiveValue) (LiveValue, error) {
		method, err := target.Object.Get(str(name))
		if err != nil {
			return LiveValue{}, err
		}
		callable, ok := method.Object.(LiveCallable)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("fixture target is not callable")
		}
		return callable.Call(this, args)
	}
	sep := func(v LiveValue) []LiveValue { return []LiveValue{v} }
	plainObject := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]LiveValue{"length": num(2), "0": str("a"), "1": str("b")} {
			if err = o.Set(str(k), v); err != nil {
				t.Fatal(err)
			}
		}
		return LiveValue{Object: o}
	}
	barObject := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		f, err := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
			return str("|"), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = o.Set(str("toString"), LiveValue{Object: f}); err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	run := map[string]func() (LiveValue, error){
		"string-of-bytes":   func() (LiveValue, error) { return toStringValue(r, bytes(1, 2, 3)) },
		"tostring-bytes":    func() (LiveValue, error) { return call(typedProto, "toString", bytes(13, 20, 27)) },
		"concat-coercion":   func() (LiveValue, error) { return toStringValue(r, bytes(7, 8)) },
		"template-coercion": func() (LiveValue, error) { return toStringValue(r, bytes(9)) },
		"empty":             func() (LiveValue, error) { return call(typedProto, "toString", zeros(0)) },
		"single":            func() (LiveValue, error) { return call(typedProto, "toString", bytes(0)) },
		"zeros":             func() (LiveValue, error) { return call(typedProto, "toString", zeros(3)) },
		"join-default":      func() (LiveValue, error) { return call(typedProto, "join", bytes(1, 2, 3)) },
		"join-dash":         func() (LiveValue, error) { return call(typedProto, "join", bytes(1, 2, 3), sep(str("-"))...) },
		"join-empty":        func() (LiveValue, error) { return call(typedProto, "join", bytes(1, 2, 3), sep(str(""))...) },
		"join-undefined": func() (LiveValue, error) {
			return call(typedProto, "join", bytes(1, 2, 3), sep(LivePrimitive(Undefined()))...)
		},
		"join-null": func() (LiveValue, error) {
			return call(typedProto, "join", bytes(1, 2, 3), sep(LivePrimitive(Null()))...)
		},
		"join-number": func() (LiveValue, error) { return call(typedProto, "join", bytes(1, 2, 3), sep(num(0))...) },
		"join-object": func() (LiveValue, error) { return call(typedProto, "join", bytes(1, 2, 3), sep(barObject())...) },
		"join-symbol": func() (LiveValue, error) {
			return call(typedProto, "join", bytes(1, 2), sep(LiveValue{Symbol: NewLiveSymbol("x")})...)
		},
		"join-on-plain-array": func() (LiveValue, error) {
			array, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			if err != nil {
				return LiveValue{}, err
			}
			for i, v := range []float64{4, 5, 6} {
				if err = array.Set(str(itoa(i)), num(v)); err != nil {
					return LiveValue{}, err
				}
			}
			return call(typedProto, "join", LiveValue{Object: array}, sep(str("-"))...)
		},
		"tostring-on-plain-object": func() (LiveValue, error) { return call(typedProto, "toString", plainObject()) },
		"tostring-on-nullish": func() (LiveValue, error) {
			return call(typedProto, "toString", LivePrimitive(Null()))
		},
		"subarray-tostring": func() (LiveValue, error) {
			sub, err := call(typedProto, "subarray", bytes(1, 2, 3, 4), num(1), num(3))
			if err != nil {
				return LiveValue{}, err
			}
			return call(typedProto, "toString", sub)
		},
	}
	compared := 0
	for _, want := range fixture.Results {
		if want.Name == "identity" {
			// %TypedArray%.prototype.toString must be the very same function
			// object as Array.prototype.toString, as observed.
			typed, err := r.TypedArrayPrototype.Get(str("toString"))
			if err != nil {
				t.Fatal(err)
			}
			plain, err := r.ArrayPrototype.Get(str("toString"))
			if err != nil {
				t.Fatal(err)
			}
			if typed.Object == nil || typed.Object != plain.Object {
				t.Fatal("typed toString is not the same function object as Array.prototype.toString")
			}
			_, present, err := r.TypedArrayPrototype.OwnProperty(str("join"))
			if err != nil {
				t.Fatal(err)
			}
			if !present {
				t.Fatal("typed prototype has no own join")
			}
			compared++
			continue
		}
		if want.Name == "long" {
			values := make([]float64, 300)
			for i := range values {
				values[i] = float64((i*7 + 13) & 255)
			}
			got, err := call(typedProto, "toString", bytes(values...))
			if err != nil {
				t.Fatal(err)
			}
			text := got.Primitive.Str
			if want.Result == nil {
				t.Fatal("missing original long result")
			}
			if itoa(len(UTF16Units(text)))+":"+firstUnits(text, 40) != want.Result.Text {
				t.Fatalf("long toString %q, original %q", itoa(len(UTF16Units(text)))+":"+firstUnits(text, 40), want.Result.Text)
			}
			compared++
			continue
		}
		body, known := run[want.Name]
		if !known {
			t.Fatalf("no Go case for %q", want.Name)
		}
		got, callErr := body()
		if want.Error != "" {
			if callErr == nil {
				t.Fatalf("%s returned %q; original threw %s", want.Name, got.Primitive.Str, want.Error)
			}
			compared++
			continue
		}
		if callErr != nil {
			t.Fatalf("%s: %v; original returned a value", want.Name, callErr)
		}
		if want.Result == nil || want.Result.Kind != "string" {
			t.Fatalf("unexpected original result for %s", want.Name)
		}
		if got.Object != nil || got.Primitive.Kind != KindString || got.Primitive.Str != want.Result.Text {
			t.Fatalf("%s = %q, original %q", want.Name, got.Primitive.Str, want.Result.Text)
		}
		compared++
	}
	if compared != len(fixture.Results) {
		t.Fatalf("compared %d of %d cases", compared, len(fixture.Results))
	}
}

func firstUnits(s string, n int) string {
	u := UTF16Units(s)
	if len(u) > n {
		u = u[:n]
	}
	return UTF16String(u)
}

// toStringValue is the observable String(x) coercion path, which for a typed
// array runs its prototype toString.
func toStringValue(r *LiveCoreRealm, v LiveValue) (LiveValue, error) {
	text, err := r.Coercion.ToString(v)
	if err != nil {
		return LiveValue{}, err
	}
	return LivePrimitive(String(text)), nil
}
