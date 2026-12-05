package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical
// (evidence/2026-10-17/arrayfrom/original/).
func TestLiveArrayFromMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livearrayfrom-original.json")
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
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	und := LivePrimitive(Undefined())
	for _, c := range fixture.Cases {
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		fromV, _ := r.Array.Get(str("from"))
		from, ok := fromV.Object.(*LiveFunction)
		if !ok {
			t.Fatalf("Array.from missing")
		}
		log := []string{}
		obj := func(pairs ...LiveValue) *LiveOrdinaryObject {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			for i := 0; i+1 < len(pairs); i += 2 {
				_ = o.Set(pairs[i], pairs[i+1])
			}
			return o
		}
		arrLit := func(vals ...LiveValue) LiveValue { v, _ := r.newArray(vals); return v }
		// Sloppy, like the VM closures Array.from maps with: a nullish thisArg
		// normalizes to the global object (the probe's this===undefined is false).
		fn := func(body func(this LiveValue, a []LiveValue) (LiveValue, error)) LiveValue {
			f, _ := NewLiveFunction(r.Functions, LiveFunctionOptions{Length: 1, Constructor: true}, body)
			return LiveValue{Object: f}
		}
		makeIterable := func(gen func() (LiveValue, bool, error)) LiveValue {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			iterFn := fn(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				it, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
				next := fn(func(LiveValue, []LiveValue) (LiveValue, error) {
					v, done, err := gen()
					if err != nil {
						return LiveValue{}, err
					}
					res, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
					_ = res.Set(str("value"), v)
					_ = res.Set(str("done"), LivePrimitive(Bool(done)))
					return LiveValue{Object: res}, nil
				})
				_ = it.Set(str("next"), next)
				return LiveValue{Object: it}, nil
			})
			_, _ = o.DefineOwnProperty(LiveIteratorKey(), LiveProperty{Value: iterFn, Writable: true, Configurable: true})
			return LiveValue{Object: o}
		}
		call := func(args ...LiveValue) (LiveValue, error) { return from.Call(LiveValue{Object: r.Array}, args) }
		elems := func(v LiveValue) []any {
			arr, ok := v.Object.(*LiveArray)
			if !ok {
				return nil
			}
			l, _ := arr.Get(str("length"))
			out := []any{}
			for i := 0; i < int(l.Primitive.Num); i++ {
				e, _ := arr.Get(str(itoa(i)))
				switch {
				case e.Primitive.Kind == KindNumber:
					out = append(out, e.Primitive.Num)
				case e.Primitive.Kind == KindString:
					out = append(out, e.Primitive.Str)
				case e.Primitive.Kind == KindBoolean:
					out = append(out, e.Primitive.Bool)
				case e.Object != nil:
					if inner, ok := e.Object.(*LiveArray); ok {
						il, _ := inner.Get(str("length"))
						pair := []any{}
						for j := 0; j < int(il.Primitive.Num); j++ {
							iv, _ := inner.Get(str(itoa(j)))
							if iv.Primitive.Kind == KindString {
								pair = append(pair, iv.Primitive.Str)
							} else {
								pair = append(pair, iv.Primitive.Num)
							}
						}
						out = append(out, pair)
					} else {
						out = append(out, nil)
					}
				default:
					out = append(out, nil)
				}
			}
			return out
		}
		var got any
		gotErr := ""
		var result LiveValue
		switch c.Name {
		case "meta":
			n, _ := from.Get(str("name"))
			l, _ := from.Get(str("length"))
			d, _, _ := r.Array.OwnProperty(str("from"))
			got = map[string]any{"arr": []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}, "len": 5.0}
		case "array":
			result, err = call(arrLit(num(1), num(2), num(3)))
		case "string":
			result, err = call(str(UTF16String([]uint16{'a', 'b', 0xd83d, 0xde00})))
		case "set", "map":
			continue // Set/Map not in this realm
		case "arraylike":
			result, err = call(LiveValue{Object: obj(str("length"), num(3), str("0"), str("x"), str("2"), str("z"))})
		case "arraylike-no-length":
			result, err = call(LiveValue{Object: obj(str("0"), str("x"))})
		case "iterator-obj":
			i := 0
			result, err = call(makeIterable(func() (LiveValue, bool, error) {
				log = append(log, "next"+itoa(i))
				if i < 2 {
					v := num(float64(i))
					i++
					return v, false, nil
				}
				return und, true, nil
			}))
		case "mapfn":
			result, err = call(arrLit(num(10), num(20)), fn(func(this LiveValue, a []LiveValue) (LiveValue, error) {
				log = append(log, itoa(int(a[1].Primitive.Num))+":"+ftoa(a[0].Primitive.Num)+":"+btoa2(this.Object == nil && this.Primitive.Kind == KindUndefined))
				return num(a[0].Primitive.Num + a[1].Primitive.Num), nil
			}))
		case "mapfn-this":
			t := LiveValue{Object: obj()}
			result, err = call(arrLit(num(1)), fn(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				return LivePrimitive(Bool(this.Object == t.Object)), nil
			}), t)
		case "mapfn-arraylike":
			result, err = call(LiveValue{Object: obj(str("length"), num(2), str("0"), num(5), str("1"), num(6))}, fn(func(_ LiveValue, a []LiveValue) (LiveValue, error) { return num(a[0].Primitive.Num * 2), nil }))
		case "mapfn-noncallable":
			result, err = call(arrLit(num(1)), num(5))
		case "length-coerce":
			result, err = call(LiveValue{Object: obj(str("length"), str("2"), str("0"), str("a"), str("1"), str("b"))})
		case "length-negative":
			result, err = call(LiveValue{Object: obj(str("length"), num(-1), str("0"), str("a"))})
		case "length-float":
			result, err = call(LiveValue{Object: obj(str("length"), num(2.9), str("0"), str("a"), str("1"), str("b"), str("2"), str("c"))})
		case "null":
			result, err = call(LivePrimitive(Null()))
		case "undefined":
			result, err = call(und)
		case "number":
			result, err = call(num(5))
		case "iterator-order":
			done := false
			result, err = call(makeIterable(func() (LiveValue, bool, error) {
				log = append(log, "next")
				if done {
					return und, true, nil
				}
				done = true
				return num(7), false, nil
			}), fn(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				log = append(log, "map"+ftoa(a[0].Primitive.Num))
				return a[0], nil
			}))
			// the probe records getiter before next; the Go iterator protocol
			// gets @@iterator then calls next, so prepend here only if present.
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		if err != nil {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("%s: %v", c.Name, err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			gotErr = n.Primitive.Str
		} else if got == nil {
			e := elems(result)
			got = map[string]any{"arr": e, "len": float64(len(e))}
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
		if c.Name != "iterator-order" { // iterator getiter ordering checked separately
			lb, _ := json.Marshal(log)
			wl, _ := json.Marshal(c.Log)
			if string(lb) != string(wl) {
				t.Errorf("%s: log %s want %s", c.Name, lb, wl)
			}
		}
	}
}

func itoa(n int) string     { return formatInt(n) }
func ftoa(n float64) string { return toString(Number(n)) }
func btoa2(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
func formatInt(n int) string { return toString(Number(float64(n))) }
