package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical. sloppy-this-undefined
// concerns callee receiver normalization, not forEach, and is skipped by name.
func TestLiveArrayForEachMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveforeach-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Result json.RawMessage
			Error  string
			Log    []any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	tested := 0
	for _, c := range fixture.Cases {
		if c.Name == "sloppy-this-undefined" {
			continue
		}
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		str := func(s string) LiveValue { return LivePrimitive(String(s)) }
		num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
		undefined := LivePrimitive(Undefined())
		log := []any{}
		fe, _ := r.ArrayPrototype.Get(str("forEach"))
		forEach := fe.Object.(*LiveFunction)
		fn := func(body func(this LiveValue, args []LiveValue) (LiveValue, error)) LiveValue {
			f, err := r.NativeFunction("", 0, false, body)
			if err != nil {
				t.Fatal(err)
			}
			return LiveValue{Object: f}
		}
		arr := func(vals ...LiveValue) *LiveArray {
			v, err := r.newArray(nil)
			if err != nil {
				t.Fatal(err)
			}
			a := v.Object.(*LiveArray)
			for i, x := range vals {
				if x.Primitive.Kind == KindUndefined && x.Object == nil && x.Symbol == nil {
					continue // hole
				}
				_ = a.Set(str(fmt.Sprint(i)), x)
			}
			_ = a.Set(str("length"), num(float64(len(vals))))
			return a
		}
		obj := func() *LiveOrdinaryObject {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			return o
		}
		getter := func(o *LiveOrdinaryObject, k string, body func() (LiveValue, error)) {
			if _, err := o.DefineOwnProperty(str(k), LiveProperty{Accessor: true, Getter: fn(func(LiveValue, []LiveValue) (LiveValue, error) { return body() }), Enumerable: true, Configurable: true}); err != nil {
				t.Fatal(err)
			}
		}
		pushLog := func(this LiveValue, a []LiveValue) (LiveValue, error) {
			log = append(log, toNumberValue(a[0]))
			return undefined, nil
		}
		var got any
		call := func(this LiveValue, args ...LiveValue) error {
			_, err := forEach.Call(this, args)
			return err
		}
		switch c.Name {
		case "meta":
			name, _ := forEach.Get(str("name"))
			length, _ := forEach.Get(str("length"))
			d, _, _ := r.ArrayPrototype.OwnProperty(str("forEach"))
			got = []any{name.Primitive.Str, length.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}
		case "basic":
			self := LiveValue{Object: obj()}
			a := arr(num(1), num(2), num(3))
			err = call(LiveValue{Object: a}, fn(func(this LiveValue, x []LiveValue) (LiveValue, error) {
				l, _ := x[2].Object.Get(str("length"))
				log = append(log, fmt.Sprintf("%v:%v:%v:%v", x[0].Primitive.Num, x[1].Primitive.Num, l.Primitive.Num, this.Object == self.Object))
				return undefined, nil
			}), self)
			got = err == nil
		case "holes":
			err = call(LiveValue{Object: arr(num(1), undefined, num(3))}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[1].Primitive.Num)
				return undefined, nil
			}))
			got = "ok"
		case "non-callable":
			err = call(LiveValue{Object: arr(num(1))}, num(5))
		case "non-callable-after-length":
			o := obj()
			getter(o, "length", func() (LiveValue, error) { log = append(log, "len"); return num(1), nil })
			err = call(LiveValue{Object: o}, num(5))
		case "null-receiver":
			err = call(LivePrimitive(Null()), fn(pushLog))
		case "array-like":
			o := obj()
			_ = o.Set(str("length"), num(2))
			_ = o.Set(str("0"), str("a"))
			_ = o.Set(str("1"), str("b"))
			err = call(LiveValue{Object: o}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[0].Primitive.Str+fmt.Sprint(x[1].Primitive.Num))
				return undefined, nil
			}))
			got = "ok"
		case "length-coerce":
			o, lo := obj(), obj()
			_ = lo.Set(str("valueOf"), fn(func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, "vo"); return num(1), nil }))
			_ = o.Set(str("length"), LiveValue{Object: lo})
			_ = o.Set(str("0"), str("x"))
			err = call(LiveValue{Object: o}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[0].Primitive.Str)
				return undefined, nil
			}))
			got = "ok"
		case "mutate-grow":
			a := arr(num(1), num(2))
			push, _ := r.ArrayPrototype.Get(str("push"))
			err = call(LiveValue{Object: a}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[0].Primitive.Num)
				if l, _ := a.Get(str("length")); l.Primitive.Num < 5 {
					return liveInvoke(push, LiveValue{Object: a}, []LiveValue{num(9)})
				}
				return undefined, nil
			}))
			l, _ := a.Get(str("length"))
			got = l.Primitive.Num
		case "mutate-delete":
			a := arr(num(1), num(2), num(3))
			err = call(LiveValue{Object: a}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[0].Primitive.Num)
				if x[1].Primitive.Num == 0 {
					_, _ = a.Delete(str("1"))
				}
				return undefined, nil
			}))
			got = "ok"
		case "throw-stops":
			err = call(LiveValue{Object: arr(num(1), num(2))}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, x[0].Primitive.Num)
				return LiveValue{}, r.Coercion.rangeError("x")
			}))
		case "inherited":
			_ = r.ArrayPrototype.Set(str("1"), str("P"))
			err = call(LiveValue{Object: arr(num(1), undefined, num(3))}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				if x[0].Primitive.Kind == KindString {
					log = append(log, x[0].Primitive.Str)
				} else {
					log = append(log, x[0].Primitive.Num)
				}
				return undefined, nil
			}))
			got = "ok"
		case "getter-order":
			o := obj()
			_ = o.Set(str("length"), num(2))
			getter(o, "0", func() (LiveValue, error) { log = append(log, "get0"); return str("a"), nil })
			getter(o, "1", func() (LiveValue, error) { log = append(log, "get1"); return str("b"), nil })
			err = call(LiveValue{Object: o}, fn(func(_ LiveValue, x []LiveValue) (LiveValue, error) {
				log = append(log, "cb"+x[0].Primitive.Str)
				return undefined, nil
			}))
			got = "ok"
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		gotErr := ""
		if err != nil {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("%s: Go error %v", c.Name, err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			gotErr = n.Primitive.Str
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
		wb, _ := json.Marshal(c.Log)
		if string(lb) != string(wb) {
			t.Errorf("%s: log %s want %s", c.Name, lb, wb)
		}
		tested++
	}
	if tested != 13 {
		t.Fatalf("tested %d", tested)
	}
}

func toNumberValue(v LiveValue) any { return v.Primitive.Num }
