package vm

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Set, Map, WeakMap and WeakSet compared against the ORIGINAL engines over the
// probed case matrix. This test exists because the first version of the Set
// constructor stored undefined as the entry value, so iteration and forEach
// yielded nothing — a size-only check had not caught it.
func TestLiveCollectionsMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livecollections-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Baseline string `json:"baseline"`
		Results  []struct {
			Name   string `json:"name"`
			Error  string `json:"error"`
			Result *struct {
				Kind    string          `json:"kind"`
				Text    string          `json:"text"`
				Boolean bool            `json:"boolean"`
				Items   []string        `json:"items"`
				Tag     string          `json:"tag"`
				Record  json.RawMessage `json:"record"`
			} `json:"result"`
		} `json:"results"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Baseline != "node" {
		t.Fatalf("unexpected fixture provenance %q", fixture.Baseline)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	array := func(values ...LiveValue) LiveValue {
		a, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range values {
			if err = a.Set(str(strconv.Itoa(i)), v); err != nil {
				t.Fatal(err)
			}
		}
		return LiveValue{Object: a}
	}
	object := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	ctorOf := func(name string) *LiveFunction {
		v, err := r.Global.Get(str(name))
		if err != nil {
			t.Fatal(err)
		}
		f, ok := v.Object.(*LiveFunction)
		if !ok {
			t.Fatalf("global %s is not a function", name)
		}
		return f
	}
	build := func(name string, args ...LiveValue) LiveValue {
		v, err := ctorOf(name).Construct(args)
		if err != nil {
			t.Fatalf("new %s: %v", name, err)
		}
		return v
	}
	call := func(receiver LiveValue, method string, args ...LiveValue) (LiveValue, error) {
		m, err := receiver.Object.Get(str(method))
		if err != nil {
			return LiveValue{}, err
		}
		callable, ok := m.Object.(LiveCallable)
		if !ok {
			return LiveValue{}, r.Coercion.typeError(method + " is not callable")
		}
		return callable.Call(receiver, args)
	}
	size := func(c LiveValue) (LiveValue, error) { return c.Object.Get(str("size")) }
	// drainValues walks @@iterator and renders the yielded values, which is what
	// the probe's Array.from(...) cases observe.
	drainValues := func(c LiveValue) (LiveValue, error) {
		method, err := c.Object.Get(LiveIteratorKey())
		if err != nil {
			return LiveValue{}, err
		}
		callable, ok := method.Object.(LiveCallable)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("@@iterator is not callable")
		}
		iterator, err := callable.Call(c, nil)
		if err != nil {
			return LiveValue{}, err
		}
		items := []string{}
		for i := 0; i < 100; i++ {
			step, err := call(iterator, "next")
			if err != nil {
				return LiveValue{}, err
			}
			done, err := step.Object.Get(str("done"))
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(done) {
				break
			}
			value, err := step.Object.Get(str("value"))
			if err != nil {
				return LiveValue{}, err
			}
			items = append(items, toString(value.Primitive))
		}
		return str("ITEMS:" + strings.Join(items, ",")), nil
	}
	list := func(values ...LiveValue) (LiveValue, error) { return array(values...), nil }
	_ = list
	cases := map[string]func() (LiveValue, error){
		"set-empty-size": func() (LiveValue, error) { return size(build("Set")) },
		"set-add-size": func() (LiveValue, error) {
			s := build("Set")
			for _, v := range []float64{1, 2, 1} {
				if _, err := call(s, "add", num(v)); err != nil {
					return LiveValue{}, err
				}
			}
			return size(s)
		},
		"set-from-iterable": func() (LiveValue, error) {
			return size(build("Set", array(num(3), num(1), num(3), num(2))))
		},
		"set-order": func() (LiveValue, error) {
			s := build("Set", array(num(3), num(1), num(2)))
			seen := []string{}
			cb, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				seen = append(seen, toString(liveArgument(args, 0).Primitive))
				return LivePrimitive(Undefined()), nil
			})
			if err != nil {
				return LiveValue{}, err
			}
			if _, err = call(s, "forEach", LiveValue{Object: cb}); err != nil {
				return LiveValue{}, err
			}
			return str("ITEMS:" + strings.Join(seen, ",")), nil
		},
		"set-values-spread": func() (LiveValue, error) {
			return drainValues(build("Set", array(num(5), num(6))))
		},
		"set-clear": func() (LiveValue, error) {
			s := build("Set", array(num(1), num(2)))
			if _, err := call(s, "clear"); err != nil {
				return LiveValue{}, err
			}
			return size(s)
		},
		"set-samevaluezero": func() (LiveValue, error) {
			s := build("Set")
			for _, v := range []LiveValue{num(liveCanonicalNaN()), num(liveCanonicalNaN()), num(0), num(negativeZero())} {
				if _, err := call(s, "add", v); err != nil {
					return LiveValue{}, err
				}
			}
			return size(s)
		},
		"map-basics": func() (LiveValue, error) {
			m := build("Map")
			if _, err := call(m, "set", str("a"), num(1)); err != nil {
				return LiveValue{}, err
			}
			if _, err := call(m, "set", str("a"), num(2)); err != nil {
				return LiveValue{}, err
			}
			parts := []string{}
			for _, step := range []func() (LiveValue, error){
				func() (LiveValue, error) { return size(m) },
				func() (LiveValue, error) { return call(m, "get", str("a")) },
				func() (LiveValue, error) { return call(m, "has", str("a")) },
				func() (LiveValue, error) { return call(m, "get", str("z")) },
			} {
				v, err := step()
				if err != nil {
					return LiveValue{}, err
				}
				parts = append(parts, toString(v.Primitive))
			}
			return str("ITEMS:" + strings.Join(parts, ",")), nil
		},
		"map-from-entries": func() (LiveValue, error) {
			m := build("Map", array(array(num(1), str("a")), array(num(2), str("b"))))
			s, err := size(m)
			if err != nil {
				return LiveValue{}, err
			}
			got, err := call(m, "get", num(2))
			if err != nil {
				return LiveValue{}, err
			}
			return str("ITEMS:" + toString(s.Primitive) + "," + toString(got.Primitive)), nil
		},
		"weakmap-basics": func() (LiveValue, error) {
			k := object()
			w := build("WeakMap")
			if _, err := call(w, "set", k, num(7)); err != nil {
				return LiveValue{}, err
			}
			parts := []string{}
			for _, step := range []func() (LiveValue, error){
				func() (LiveValue, error) { return call(w, "get", k) },
				func() (LiveValue, error) { return call(w, "has", k) },
				func() (LiveValue, error) { return call(w, "has", object()) },
				func() (LiveValue, error) { return call(w, "get", object()) },
			} {
				v, err := step()
				if err != nil {
					return LiveValue{}, err
				}
				parts = append(parts, toString(v.Primitive))
			}
			return str("ITEMS:" + strings.Join(parts, ",")), nil
		},
		"weakmap-primitive-key-set": func() (LiveValue, error) {
			return call(build("WeakMap"), "set", num(1), num(2))
		},
		"weakmap-primitive-key-get": func() (LiveValue, error) {
			return call(build("WeakMap"), "get", num(1))
		},
		"weakmap-primitive-key-has": func() (LiveValue, error) {
			return call(build("WeakMap"), "has", num(1))
		},
		"weakmap-no-size": func() (LiveValue, error) {
			v, err := build("WeakMap").Object.Get(str("size"))
			if err != nil {
				return LiveValue{}, err
			}
			return str(typeOf(v.Primitive)), nil
		},
		"weakset-basics": func() (LiveValue, error) {
			k := object()
			w := build("WeakSet")
			if _, err := call(w, "add", k); err != nil {
				return LiveValue{}, err
			}
			a, err := call(w, "has", k)
			if err != nil {
				return LiveValue{}, err
			}
			bb, err := call(w, "has", object())
			if err != nil {
				return LiveValue{}, err
			}
			return str("ITEMS:" + toString(a.Primitive) + "," + toString(bb.Primitive)), nil
		},
		"weakset-primitive": func() (LiveValue, error) {
			return call(build("WeakSet"), "add", num(1))
		},
		"set-no-new":     func() (LiveValue, error) { return callCtor(r, ctorOf("Set"), num(1)) },
		"map-no-new":     func() (LiveValue, error) { return callCtor(r, ctorOf("Map")) },
		"weakmap-no-new": func() (LiveValue, error) { return callCtor(r, ctorOf("WeakMap")) },
		"weakset-no-new": func() (LiveValue, error) { return callCtor(r, ctorOf("WeakSet")) },
	}
	compared := 0
	for _, want := range fixture.Results {
		body, known := cases[want.Name]
		if !known {
			continue
		}
		got, callErr := body()
		if want.Error != "" {
			if callErr == nil {
				t.Fatalf("%s returned a value; original threw %s", want.Name, want.Error)
			}
			if message := thrownText(callErr); message != want.Error {
				t.Fatalf("%s threw %q, original %q", want.Name, message, want.Error)
			}
			compared++
			continue
		}
		if callErr != nil {
			t.Fatalf("%s: %v; original returned a value", want.Name, callErr)
		}
		if want.Result == nil {
			t.Fatalf("%s has no original result", want.Name)
		}
		expected := want.Result.Text
		switch want.Result.Kind {
		case "array":
			expected = "ITEMS:" + strings.Join(want.Result.Items, ",")
		case "boolean":
			expected = "true"
			if !want.Result.Boolean {
				expected = "false"
			}
		case "undefined":
			expected = "undefined"
		case "null":
			expected = "null"
		}
		rendered := toString(got.Primitive)
		if got.Object != nil {
			rendered = "object"
		}
		if rendered != expected {
			t.Fatalf("%s = %q, original %q", want.Name, rendered, expected)
		}
		compared++
	}
	if compared != len(cases) {
		t.Fatalf("compared %d of %d Go cases", compared, len(cases))
	}
	t.Logf("compared %d original cases", compared)
}

// callCtor calls a constructor without new, which the originals reject.
func callCtor(r *LiveCoreRealm, f *LiveFunction, args ...LiveValue) (LiveValue, error) {
	return f.Call(LivePrimitive(Undefined()), args)
}
