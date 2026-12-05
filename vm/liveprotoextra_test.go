package vm

import (
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Array.prototype.keys/filter/reduce and Number.prototype.toFixed, compared
// against the ORIGINAL engines over the probed case matrix. Node is the
// baseline; goja differences are recorded in the fixture, not matched.
func TestLiveProtoExtrasMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveprotoextra-original.json")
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
				Items  []string        `json:"items"`
				Length int             `json:"length"`
				Record json.RawMessage `json:"record"`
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
	// arrayOf builds a real Array; a negative marker leaves a hole.
	arrayOf := func(values ...float64) LiveValue {
		a, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range values {
			if v < 0 {
				continue
			}
			if err = a.Set(str(strconv.Itoa(i)), num(v)); err != nil {
				t.Fatal(err)
			}
		}
		if err = a.Set(str("length"), num(float64(len(values)))); err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: a}
	}
	arrayLike := func(fields map[string]LiveValue) LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range fields {
			if err = o.Set(str(k), v); err != nil {
				t.Fatal(err)
			}
		}
		return LiveValue{Object: o}
	}
	fn := func(name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, float64(length), false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	call := func(owner LiveObject, name string, this LiveValue, args ...LiveValue) (LiveValue, error) {
		method, err := owner.Get(str(name))
		if err != nil {
			return LiveValue{}, err
		}
		callable, ok := method.Object.(LiveCallable)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("fixture target " + name + " is not callable")
		}
		return callable.Call(this, args)
	}
	arrayProto, numberProto := LiveObject(r.ArrayPrototype), LiveObject(r.NumberPrototype)
	// drain walks an iterator with next() and renders its values like the probe.
	drain := func(iterator LiveValue) (LiveValue, error) {
		items := []string{}
		for i := 0; i < 1000; i++ {
			step, err := call(iterator.Object, "next", iterator)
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
	always := fn("", 1, func(LiveValue, []LiveValue) (LiveValue, error) { return LivePrimitive(Bool(true)), nil })
	sum := fn("", 2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return num(toNumber(liveArgument(args, 0).Primitive) + toNumber(liveArgument(args, 1).Primitive)), nil
	})
	type probe func() (LiveValue, error)
	logged := func(record *[]string, body func(*[]string, []LiveValue) LiveValue) LiveValue {
		return fn("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) { return body(record, args), nil })
	}
	cases := map[string]probe{}
	cases["keys-basic"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayOf(7, 8, 9))
		if err != nil {
			return LiveValue{}, err
		}
		return drain(it)
	}
	cases["keys-empty"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayOf())
		if err != nil {
			return LiveValue{}, err
		}
		return drain(it)
	}
	cases["keys-holes"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayOf(1, -1, -1, 4))
		if err != nil {
			return LiveValue{}, err
		}
		return drain(it)
	}
	cases["keys-arraylike"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayLike(map[string]LiveValue{"length": num(3)}))
		if err != nil {
			return LiveValue{}, err
		}
		return drain(it)
	}
	cases["keys-length-coercion"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayLike(map[string]LiveValue{"length": str("2")}))
		if err != nil {
			return LiveValue{}, err
		}
		return drain(it)
	}
	cases["keys-tag"] = func() (LiveValue, error) {
		it, err := call(arrayProto, "keys", arrayOf(1))
		if err != nil {
			return LiveValue{}, err
		}
		tag, err := it.Object.Get(LiveToStringTagKey())
		if err != nil {
			return LiveValue{}, err
		}
		return str("[object " + tag.Primitive.Str + "]"), nil
	}
	cases["filter-basic"] = func() (LiveValue, error) {
		even := fn("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			n := toNumber(liveArgument(args, 0).Primitive)
			return LivePrimitive(Bool(int64(n)%2 == 0)), nil
		})
		return call(arrayProto, "filter", arrayOf(1, 2, 3, 4), even)
	}
	cases["filter-thisarg"] = func() (LiveValue, error) {
		keep := fn("", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			if this.Object == nil {
				return LivePrimitive(Bool(false)), nil
			}
			return this.Object.Get(str("keep"))
		})
		return call(arrayProto, "filter", arrayOf(1, 2), keep, arrayLike(map[string]LiveValue{"keep": LivePrimitive(Bool(true))}))
	}
	cases["filter-result-holes"] = func() (LiveValue, error) {
		return call(arrayProto, "filter", arrayOf(1, -1, -1, 4), always)
	}
	cases["filter-not-callable"] = func() (LiveValue, error) {
		return call(arrayProto, "filter", arrayOf(1), num(1))
	}
	cases["filter-nullish-receiver"] = func() (LiveValue, error) {
		return call(arrayProto, "filter", LivePrimitive(Null()), always)
	}
	cases["filter-callback-throws"] = func() (LiveValue, error) {
		boom := fn("", 1, func(LiveValue, []LiveValue) (LiveValue, error) {
			return LiveValue{}, &LiveThrown{LivePrimitive(String("filter-failure"))}
		})
		return call(arrayProto, "filter", arrayOf(1, 2), boom)
	}
	cases["filter-arraylike"] = func() (LiveValue, error) {
		return call(arrayProto, "filter", arrayLike(map[string]LiveValue{"length": num(2), "0": str("a"), "1": str("b")}), always)
	}
	cases["reduce-no-initial"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(1, 2, 3), sum)
	}
	cases["reduce-initial"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(1, 2, 3), sum, num(10))
	}
	cases["reduce-empty-no-initial"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(), sum)
	}
	cases["reduce-empty-initial"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(), sum, num(5))
	}
	cases["reduce-holes-no-initial"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(-1, -1, 7, -1, -1, 9), sum)
	}
	cases["reduce-not-callable"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayOf(1), num(1))
	}
	cases["reduce-nullish-receiver"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", LivePrimitive(Null()), sum)
	}
	cases["reduce-callback-throws"] = func() (LiveValue, error) {
		boom := fn("", 2, func(LiveValue, []LiveValue) (LiveValue, error) {
			return LiveValue{}, &LiveThrown{LivePrimitive(String("reduce-failure"))}
		})
		return call(arrayProto, "reduce", arrayOf(1, 2), boom)
	}
	cases["reduce-arraylike"] = func() (LiveValue, error) {
		return call(arrayProto, "reduce", arrayLike(map[string]LiveValue{"length": num(2), "0": num(1), "1": num(2)}), sum)
	}
	// Visit-order cases: the probe recorded a joined string of callback arguments.
	cases["filter-args"] = func() (LiveValue, error) {
		record := []string{}
		cb := logged(&record, func(log *[]string, args []LiveValue) LiveValue {
			*log = append(*log, toString(liveArgument(args, 0).Primitive)+"/"+
				toString(liveArgument(args, 1).Primitive)+"/2")
			return LivePrimitive(Bool(true))
		})
		if _, err := call(arrayProto, "filter", arrayOf(9, 8), cb); err != nil {
			return LiveValue{}, err
		}
		return str(strings.Join(record, ",")), nil
	}
	cases["filter-holes"] = func() (LiveValue, error) {
		record := []string{}
		cb := logged(&record, func(log *[]string, args []LiveValue) LiveValue {
			*log = append(*log, toString(liveArgument(args, 1).Primitive))
			return LivePrimitive(Bool(true))
		})
		if _, err := call(arrayProto, "filter", arrayOf(1, -1, -1, 4), cb); err != nil {
			return LiveValue{}, err
		}
		return str(strings.Join(record, ",")), nil
	}
	cases["reduce-holes"] = func() (LiveValue, error) {
		record := []string{}
		cb := fn("", 2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			record = append(record, toString(liveArgument(args, 2).Primitive))
			return liveArgument(args, 0), nil
		})
		if _, err := call(arrayProto, "reduce", arrayOf(1, -1, -1, 4), cb, num(0)); err != nil {
			return LiveValue{}, err
		}
		return str(strings.Join(record, ",")), nil
	}
	cases["reduce-args"] = func() (LiveValue, error) {
		record := []string{}
		cb := fn("", 2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			record = append(record, toString(liveArgument(args, 0).Primitive)+"|"+
				toString(liveArgument(args, 1).Primitive)+"|"+
				toString(liveArgument(args, 2).Primitive)+"|2")
			return liveArgument(args, 1), nil
		})
		if _, err := call(arrayProto, "reduce", arrayOf(9, 8), cb, num(0)); err != nil {
			return LiveValue{}, err
		}
		return str(strings.Join(record, ",")), nil
	}
	toFixed := func(value LiveValue, args ...LiveValue) probe {
		return func() (LiveValue, error) { return call(numberProto, "toFixed", value, args...) }
	}
	cases["tofixed-default"] = toFixed(num(1.005))
	cases["tofixed-0"] = toFixed(num(1.5), num(0))
	cases["tofixed-0-neg"] = toFixed(num(-1.5), num(0))
	cases["tofixed-2-half"] = toFixed(num(1.005), num(2))
	cases["tofixed-2"] = toFixed(num(2.345), num(2))
	cases["tofixed-round-25"] = toFixed(num(2.5), num(0))
	cases["tofixed-round-145"] = toFixed(num(1.45), num(1))
	cases["tofixed-zero"] = toFixed(num(0), num(3))
	cases["tofixed-negzero"] = toFixed(num(negativeZero()), num(2))
	cases["tofixed-nan"] = toFixed(num(liveCanonicalNaN()), num(2))
	cases["tofixed-inf"] = toFixed(num(positiveInfinity()), num(2))
	cases["tofixed-neginf"] = toFixed(num(-positiveInfinity()), num(2))
	cases["tofixed-big"] = toFixed(num(1e21), num(2))
	cases["tofixed-just-under-big"] = toFixed(num(1e20), num(2))
	cases["tofixed-100"] = toFixed(num(1.1), num(100))
	cases["tofixed-101"] = toFixed(num(1.1), num(101))
	cases["tofixed-negative-digits"] = toFixed(num(1.1), num(-1))
	cases["tofixed-undefined-digits"] = toFixed(num(1.1), LivePrimitive(Undefined()))
	cases["tofixed-string-digits"] = toFixed(num(1.1), str("2"))
	cases["tofixed-on-string"] = toFixed(str("1.5"), num(1))
	cases["tofixed-small"] = toFixed(num(1e-7), num(3))
	cases["tofixed-precision"] = toFixed(num(1234.5678), num(3))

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
		if want.Result.Kind == "array" {
			expected = "ITEMS:" + strings.Join(want.Result.Items, ",")
		}
		rendered, err := renderProtoResult(r, got)
		if err != nil {
			t.Fatal(err)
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

// renderProtoResult renders a Go result the way the probe rendered the
// original: arrays as their joined items, everything else as its string.
func renderProtoResult(r *LiveCoreRealm, v LiveValue) (string, error) {
	if v.Object != nil {
		if a, ok := v.Object.(*LiveArray); ok {
			length, err := r.lengthOf(a)
			if err != nil {
				return "", err
			}
			items := []string{}
			for i := 0; i < int(length); i++ {
				element, err := a.Get(LivePrimitive(String(strconv.Itoa(i))))
				if err != nil {
					return "", err
				}
				items = append(items, toString(element.Primitive))
			}
			return "ITEMS:" + strings.Join(items, ","), nil
		}
		return "", nil
	}
	return toString(v.Primitive), nil
}

func thrownText(err error) string {
	var thrown *LiveThrown
	if !errorsAsThrown(err, &thrown) {
		return "go-error:" + err.Error()
	}
	if thrown.Value.Object != nil {
		name, nameErr := thrown.Value.Object.Get(LivePrimitive(String("name")))
		message, messageErr := thrown.Value.Object.Get(LivePrimitive(String("message")))
		if nameErr == nil && messageErr == nil {
			return "error:" + name.Primitive.Str + ":" + message.Primitive.Str
		}
		return "error:object"
	}
	if thrown.Value.Primitive.Kind == KindString {
		return "string:" + thrown.Value.Primitive.Str
	}
	return "value:" + thrown.Value.Primitive.Source()
}

func errorsAsThrown(err error, target **LiveThrown) bool {
	for err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			*target = thrown
			return true
		}
		unwrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapped.Unwrap()
	}
	return false
}

func negativeZero() float64     { return liveNegativeZero }
func positiveInfinity() float64 { return liveInfinity }

var liveNegativeZero = math.Copysign(0, -1)
var liveInfinity = math.Inf(1)
