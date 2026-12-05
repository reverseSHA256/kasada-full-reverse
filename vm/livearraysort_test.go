package vm

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Differential test for Array.prototype.sort and Array.of against the ORIGINAL
// engines' behaviour (testdata/livearraysort-original.json, Node baseline,
// produced by -mode live-array-sort-probes). Each case is rebuilt in Go and its
// result encoded in the probe's own wire shape, so a mismatch names the case.
func TestLiveArraySortMatchesOriginal(t *testing.T) {
	raw, err := os.ReadFile("testdata/livearraysort-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Results []struct {
			Name   string
			Result json.RawMessage
			Error  string
		}
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Results) == 0 {
		t.Fatal("fixture carries no cases")
	}

	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	und := LivePrimitive(Undefined())

	type env struct {
		r *LiveCoreRealm
	}
	// wire mirrors the probe's wire(): the same kinds, so the two JSON
	// documents are comparable without a translation table.
	var wire func(e *env, v LiveValue) (any, error)
	wire = func(e *env, v LiveValue) (any, error) {
		if v.Object != nil {
			if arr, ok := v.Object.(*LiveArray); ok {
				length, err := e.r.lengthOf(arr)
				if err != nil {
					return nil, err
				}
				items := []string{}
				for i := 0; i < int(length); i++ {
					item, err := arr.Get(str(strconv.Itoa(i)))
					if err != nil {
						return nil, err
					}
					if !liveDefined(item) {
						items = append(items, "<u>")
						continue
					}
					text, err := e.r.Coercion.ToString(item)
					if err != nil {
						return nil, err
					}
					items = append(items, text)
				}
				return map[string]any{"kind": "array", "items": items}, nil
			}
			return map[string]any{"kind": "object"}, nil
		}
		switch v.Primitive.Kind {
		case KindString:
			return map[string]any{"kind": "string", "text": v.Primitive.Str}, nil
		case KindNumber:
			text, err := e.r.Coercion.ToString(v)
			if err != nil {
				return nil, err
			}
			return map[string]any{"kind": "number", "text": text}, nil
		case KindBoolean:
			return map[string]any{"kind": "boolean", "boolean": v.Primitive.Bool}, nil
		case KindUndefined:
			return map[string]any{"kind": "undefined"}, nil
		case KindNull:
			return map[string]any{"kind": "null"}, nil
		}
		return nil, fmt.Errorf("unwireable primitive kind %v", v.Primitive.Kind)
	}

	for _, c := range fixture.Results {
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		e := &env{r: r}
		sortFn, err := r.ArrayPrototype.Get(str("sort"))
		if err != nil || sortFn.Object == nil {
			t.Fatalf("Array.prototype.sort missing: %v", err)
		}
		ofFn, err := r.Array.Get(str("of"))
		if err != nil || ofFn.Object == nil {
			t.Fatalf("Array.of missing: %v", err)
		}
		// newArray with a single number is `new Array(n)`, so elements are
		// always written by index: a one-element [7] must not become length 7.
		arr := func(vals ...LiveValue) LiveValue {
			v, _ := r.newArray(nil)
			for i, item := range vals {
				_ = v.Object.Set(LivePrimitive(String(strconv.Itoa(i))), item)
			}
			return v
		}
		// holey builds [1, hole, hole, 4] the way the probe's holes() does.
		holey := func() LiveValue {
			v := arr(num(1))
			_ = v.Object.Set(str("3"), num(4))
			return v
		}
		fn := func(length float64, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
			f, _ := NewLiveFunction(r.Functions, LiveFunctionOptions{Length: length, Constructor: true}, body)
			return LiveValue{Object: f}
		}
		object := func(pairs ...LiveValue) LiveValue {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			for i := 0; i+1 < len(pairs); i += 2 {
				_ = o.Set(pairs[i], pairs[i+1])
			}
			return LiveValue{Object: o}
		}
		// A toString that reports into log, for the conversion-order case.
		log := []string{}
		stringer := func(text, mark string) LiveValue {
			return object(str("toString"), fn(0, func(LiveValue, []LiveValue) (LiveValue, error) {
				log = append(log, mark)
				return str(text), nil
			}))
		}
		numeric := fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			x, err := r.Coercion.ToNumber(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			y, err := r.Coercion.ToNumber(liveArgument(args, 1))
			if err != nil {
				return LiveValue{}, err
			}
			return num(x - y), nil
		})
		callSort := func(receiver LiveValue, args ...LiveValue) (LiveValue, error) {
			return liveInvoke(sortFn, receiver, args)
		}
		callOf := func(receiver LiveValue, args ...LiveValue) (LiveValue, error) {
			return liveInvoke(ofFn, receiver, args)
		}
		// shape mirrors the probe's shape(): present values, hole markers and
		// the final length, so a hole cannot hide behind a joined string.
		shape := func(v LiveValue) (LiveValue, error) {
			length, err := r.lengthOf(v.Object)
			if err != nil {
				return LiveValue{}, err
			}
			parts := []string{}
			for i := 0; i < int(length); i++ {
				item, present, err := r.arrayElement(v, i)
				if err != nil {
					return LiveValue{}, err
				}
				if !present {
					parts = append(parts, "<hole>")
					continue
				}
				text, err := r.Coercion.ToString(item)
				if err != nil {
					return LiveValue{}, err
				}
				parts = append(parts, text)
			}
			return str(strings.Join(parts, "|") + "#" + strconv.Itoa(int(length))), nil
		}
		joined := func(v LiveValue, sep string, mapper func(LiveValue) (string, error)) (LiveValue, error) {
			length, err := r.lengthOf(v.Object)
			if err != nil {
				return LiveValue{}, err
			}
			parts := []string{}
			for i := 0; i < int(length); i++ {
				item, err := v.Object.Get(str(strconv.Itoa(i)))
				if err != nil {
					return LiveValue{}, err
				}
				text, err := mapper(item)
				if err != nil {
					return LiveValue{}, err
				}
				parts = append(parts, text)
			}
			return str(strings.Join(parts, sep)), nil
		}
		asString := func(v LiveValue) (string, error) { return r.Coercion.ToString(v) }
		field := func(v LiveValue, name string) (LiveValue, error) {
			return v.Object.Get(str(name))
		}
		byField := func(name string) LiveValue {
			return fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				x, err := field(liveArgument(args, 0), name)
				if err != nil {
					return LiveValue{}, err
				}
				y, err := field(liveArgument(args, 1), name)
				if err != nil {
					return LiveValue{}, err
				}
				a, err := r.Coercion.ToNumber(x)
				if err != nil {
					return LiveValue{}, err
				}
				b, err := r.Coercion.ToNumber(y)
				if err != nil {
					return LiveValue{}, err
				}
				return num(a - b), nil
			})
		}

		var got LiveValue
		var runErr error
		skip := false
		switch c.Name {
		case "identity":
			sf, _ := sortFn.Object.(*LiveFunction)
			of, _ := ofFn.Object.(*LiveFunction)
			name := func(f LiveValue) string {
				v, _ := f.Object.Get(str("name"))
				return v.Primitive.Str
			}
			length := func(f LiveValue) string {
				v, _ := f.Object.Get(str("length"))
				s, _ := r.Coercion.ToString(v)
				return s
			}
			if sf == nil || of == nil {
				t.Fatalf("sort/of are not functions")
			}
			got = str("sort:function/" + length(sortFn) + "/" + name(sortFn) +
				" of:function/" + length(ofFn) + "/" + name(ofFn))
		case "sort-default-strings":
			got, runErr = callSort(arr(str("c"), str("a"), str("b")))
		case "sort-default-numbers":
			got, runErr = callSort(arr(num(10), num(9), num(1), num(2)))
		case "sort-default-mixed":
			got, runErr = callSort(arr(num(20), num(3), str("10"), num(1)))
		case "sort-default-tostring":
			v, err := callSort(arr(stringer("b", "x"), stringer("a", "y")))
			if err != nil {
				runErr = err
				break
			}
			got, runErr = joined(v, "", asString)
			if runErr == nil {
				// the probe maps to String and reports an array
				parts := strings.Split(got.Primitive.Str, "")
				items := make([]LiveValue, 0, len(parts))
				for _, p := range parts {
					items = append(items, str(p))
				}
				got = arr(items...)
			}
		case "sort-comparator-numeric":
			got, runErr = callSort(arr(num(10), num(9), num(1), num(2)), numeric)
		case "sort-comparator-descending":
			got, runErr = callSort(arr(num(1), num(3), num(2)), fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				x, _ := r.Coercion.ToNumber(liveArgument(args, 0))
				y, _ := r.Coercion.ToNumber(liveArgument(args, 1))
				return num(y - x), nil
			}))
		case "sort-comparator-zero-stable":
			items := []LiveValue{}
			for _, k := range []string{"a", "b", "c"} {
				items = append(items, object(str("k"), str(k), str("v"), num(1)))
			}
			v, err := callSort(arr(items...), byField("v"))
			if err != nil {
				runErr = err
				break
			}
			got, runErr = joined(v, "", func(item LiveValue) (string, error) {
				k, err := field(item, "k")
				if err != nil {
					return "", err
				}
				return k.Primitive.Str, nil
			})
		case "sort-stable-long":
			items := []LiveValue{}
			for i := 0; i < 32; i++ {
				items = append(items, object(str("i"), num(float64(i)), str("g"), num(float64(i%2))))
			}
			v, err := callSort(arr(items...), byField("g"))
			if err != nil {
				runErr = err
				break
			}
			got, runErr = joined(v, ",", func(item LiveValue) (string, error) {
				idx, err := field(item, "i")
				if err != nil {
					return "", err
				}
				return r.Coercion.ToString(idx)
			})
		case "sort-comparator-nan":
			got, runErr = callSort(arr(num(3), num(1), num(2)), fn(2, func(LiveValue, []LiveValue) (LiveValue, error) {
				return num(liveCanonicalNaN()), nil
			}))
		case "sort-comparator-fractional":
			got, runErr = callSort(arr(num(3), num(1), num(2)), fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				x, _ := r.Coercion.ToNumber(liveArgument(args, 0))
				y, _ := r.Coercion.ToNumber(liveArgument(args, 1))
				return num((x - y) / 1000), nil
			}))
		case "sort-comparator-string-result":
			got, runErr = callSort(arr(num(3), num(1), num(2)), fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				x, _ := r.Coercion.ToNumber(liveArgument(args, 0))
				y, _ := r.Coercion.ToNumber(liveArgument(args, 1))
				text, err := r.Coercion.ToString(num(x - y))
				if err != nil {
					return LiveValue{}, err
				}
				return str(text), nil
			}))
		case "sort-undefined-last":
			v, err := callSort(arr(num(3), und, num(1)), numeric)
			if err != nil {
				runErr = err
				break
			}
			items := []LiveValue{}
			length, _ := r.lengthOf(v.Object)
			for i := 0; i < int(length); i++ {
				item, _ := v.Object.Get(str(strconv.Itoa(i)))
				text, _ := r.Coercion.ToString(item)
				items = append(items, str(text))
			}
			got = arr(items...)
		case "sort-undefined-comparator-not-called":
			seen := 0
			if _, err := callSort(arr(num(1), und, num(2)), fn(2, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				seen++
				x, _ := r.Coercion.ToNumber(liveArgument(args, 0))
				y, _ := r.Coercion.ToNumber(liveArgument(args, 1))
				return num(x - y), nil
			})); err != nil {
				runErr = err
				break
			}
			got = num(float64(seen))
		case "sort-holes-last":
			v, err := callSort(holey(), numeric)
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "sort-holes-default":
			v, err := callSort(holey())
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "sort-holes-and-undefined":
			a := arr(num(2))
			_ = a.Object.Set(str("1"), und)
			_ = a.Object.Set(str("3"), num(1))
			v, err := callSort(a, numeric)
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "sort-empty":
			v, err := callSort(arr())
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "sort-single":
			v, err := callSort(arr(num(7)))
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "sort-returns-same-object":
			a := arr(num(2), num(1))
			v, err := callSort(a)
			if err != nil {
				runErr = err
				break
			}
			same, err := liveStrictEqual(v, a)
			if err != nil {
				runErr = err
				break
			}
			got = LivePrimitive(Bool(same))
		case "sort-in-place":
			a := arr(num(2), num(1))
			if _, err := callSort(a); err != nil {
				runErr = err
				break
			}
			got, runErr = joined(a, ",", asString)
		case "sort-comparator-not-callable":
			got, runErr = callSort(arr(num(1), num(2)), num(1))
		case "sort-comparator-null":
			got, runErr = callSort(arr(num(2), num(1)), LivePrimitive(Null()))
		case "sort-comparator-undefined":
			got, runErr = callSort(arr(num(2), num(1)), und)
		case "sort-comparator-throws":
			got, runErr = callSort(arr(num(3), num(1), num(2)), fn(2, func(LiveValue, []LiveValue) (LiveValue, error) {
				return LiveValue{}, r.Coercion.rangeError("stop")
			}))
		case "sort-nullish-receiver":
			got, runErr = callSort(LivePrimitive(Null()))
		case "sort-arraylike":
			o := object(str("length"), num(3), str("0"), str("c"), str("1"), str("a"), str("2"), str("b"))
			if _, err := callSort(o); err != nil {
				runErr = err
				break
			}
			parts := ""
			for i := 0; i < 3; i++ {
				v, _ := o.Object.Get(str(strconv.Itoa(i)))
				parts += v.Primitive.Str
			}
			got = str(parts)
		case "sort-arraylike-holes":
			o := object(str("length"), num(3), str("0"), str("c"), str("2"), str("a"))
			if _, err := callSort(o); err != nil {
				runErr = err
				break
			}
			present := []string{}
			for i := 0; i < 3; i++ {
				has, err := o.Object.Has(str(strconv.Itoa(i)))
				if err != nil {
					runErr = err
					break
				}
				present = append(present, strconv.FormatBool(has))
			}
			first, _ := o.Object.Get(str("0"))
			text, _ := r.Coercion.ToString(first)
			got = str(strings.Join(present, ",") + "," + text)
		case "sort-string-receiver":
			got, runErr = callSort(str("ba"))
		case "sort-tostring-order":
			if _, err := callSort(arr(stringer("b", "x"), stringer("a", "y"))); err != nil {
				runErr = err
				break
			}
			got = str(strings.Join(log, ","))
		case "sort-negative-zero":
			v, err := callSort(arr(num(0), num(math.Copysign(0, -1))), numeric)
			if err != nil {
				runErr = err
				break
			}
			got, runErr = joined(v, ",", func(item LiveValue) (string, error) {
				if item.Primitive.Kind == KindNumber && item.Primitive.Num == 0 &&
					math.Signbit(item.Primitive.Num) {
					return "-0", nil
				}
				return "0", nil
			})
		case "sort-keys-after-sort":
			a := arr(num(2), num(1))
			if _, err := callSort(a); err != nil {
				runErr = err
				break
			}
			lister, ok := a.Object.(interface {
				OrdinaryOwnKeys() ([]LiveValue, error)
			})
			if !ok {
				t.Fatalf("%s: array does not list its own keys", c.Name)
			}
			names, err := lister.OrdinaryOwnKeys()
			if err != nil {
				runErr = err
				break
			}
			keys := []string{}
			for _, k := range names {
				if k.Primitive.Kind == KindString && k.Primitive.Str != "length" {
					keys = append(keys, k.Primitive.Str)
				}
			}
			sort.Strings(keys)
			got = str(strings.Join(keys, ","))
		case "of-basic":
			got, runErr = callOf(LiveValue{Object: r.Array}, num(1), num(2), num(3))
		case "of-empty", "of-single-number", "of-undefined-arg", "of-holes":
			args := map[string][]LiveValue{
				"of-empty":         {},
				"of-single-number": {num(7)},
				"of-undefined-arg": {und},
				"of-holes":         {num(1), und, num(3)},
			}[c.Name]
			v, err := callOf(LiveValue{Object: r.Array}, args...)
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "of-is-array":
			v, err := callOf(LiveValue{Object: r.Array}, num(1))
			if err != nil {
				runErr = err
				break
			}
			_, isArray := v.Object.(*LiveArray)
			got = LivePrimitive(Bool(isArray))
		case "of-this-not-callable":
			v, err := callOf(und, num(1), num(2))
			if err != nil {
				runErr = err
				break
			}
			got, runErr = shape(v)
		case "of-this-constructor":
			ctor := fn(1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
				if this.Object == nil {
					return LiveValue{}, fmt.Errorf("constructor called without a this")
				}
				if err := this.Object.Set(str("length"), num(0)); err != nil {
					return LiveValue{}, err
				}
				return LiveValue{}, this.Object.Set(str("tag"), liveArgument(args, 0))
			})
			v, err := callOf(ctor, str("a"), str("b"))
			if err != nil {
				runErr = err
				break
			}
			tag, _ := v.Object.Get(str("tag"))
			length, _ := v.Object.Get(str("length"))
			zero, _ := v.Object.Get(str("0"))
			one, _ := v.Object.Get(str("1"))
			tagText, _ := r.Coercion.ToString(tag)
			lengthText, _ := r.Coercion.ToString(length)
			got = str(tagText + "/" + lengthText + "/" + zero.Primitive.Str + one.Primitive.Str)
		default:
			skip = true
		}
		if skip {
			t.Errorf("%s: no Go reconstruction for this fixture case", c.Name)
			continue
		}

		gotErr := ""
		if runErr != nil {
			var thrown *LiveThrown
			if !asLiveThrown(runErr, &thrown) || thrown.Value.Object == nil {
				t.Errorf("%s: host error rather than a JS throw: %v", c.Name, runErr)
				continue
			}
			name, _ := thrown.Value.Object.Get(str("name"))
			message, _ := thrown.Value.Object.Get(str("message"))
			gotErr = "error:" + name.Primitive.Str + ":" + message.Primitive.Str
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
			continue
		}
		if c.Error != "" {
			continue
		}
		encoded, err := wire(e, got)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		mine, _ := json.Marshal(encoded)
		var want any
		_ = json.Unmarshal(c.Result, &want)
		theirs, _ := json.Marshal(want)
		var reparsed any
		_ = json.Unmarshal(mine, &reparsed)
		mine, _ = json.Marshal(reparsed)
		if string(mine) != string(theirs) {
			t.Errorf("%s: got %s want %s", c.Name, mine, theirs)
		}
	}
}
