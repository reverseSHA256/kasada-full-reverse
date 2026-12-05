package vm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"testing"
)

// Each case reconstructs evidence/2026-10-17/concat/original/concat-probes.js
// with the same synthetic inputs. Node, goja and Frida QJS agree on every
// recorded field; the fixture is the Node report.
func TestLiveStringConcatMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveconcat-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Error  string
			Log    []string
			Result *struct{ Units []uint16 }
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 19 {
		t.Fatalf("fixture has %d cases", len(fixture.Cases))
	}
	for _, want := range fixture.Cases {
		t.Run(want.Name, func(t *testing.T) {
			r, err := NewLiveCoreRealm()
			if err != nil {
				t.Fatal(err)
			}
			str := func(s string) LiveValue { return LivePrimitive(String(s)) }
			num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
			log := []string{}
			native := func(name string, body func() (LiveValue, error)) LiveValue {
				f, err := r.NativeFunction(name, 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { return body() })
				if err != nil {
					t.Fatal(err)
				}
				return LiveValue{Object: f}
			}
			object := func(props map[string]LiveValue) LiveValue {
				o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range props {
					if err = o.Set(str(k), v); err != nil {
						t.Fatal(err)
					}
				}
				return LiveValue{Object: o}
			}
			tag := func(name, v string) LiveValue {
				return object(map[string]LiveValue{
					"toString": native("toString", func() (LiveValue, error) { log = append(log, name+".toString"); return str(v), nil }),
					"valueOf":  native("valueOf", func() (LiveValue, error) { log = append(log, name+".valueOf"); return str("V" + v), nil }),
				})
			}
			proto, _ := r.StringPrototype.Get(str("concat"))
			concat := proto.Object.(*LiveFunction)
			call := func(this LiveValue, args ...LiveValue) (LiveValue, error) { return concat.Call(this, args) }
			sym := LiveValue{Symbol: NewLiveSymbol("s")}
			var got LiveValue
			switch want.Name {
			case "meta":
				name, _ := concat.Get(str("name"))
				length, _ := concat.Get(str("length"))
				d, _, _ := r.StringPrototype.OwnProperty(str("concat"))
				enumerable := d.Enumerable
				got = str(name.Primitive.Str + "/" + toString(length.Primitive) + "/" + toString(Bool(enumerable)))
			case "empty-receiver-path":
				got, err = call(str(""), str("/a-b"), str("/r"))
			case "no-args":
				got, err = call(str("x"))
			case "primitives":
				got, err = call(str(""), num(1), num(math.Copysign(0, -1)), num(math.NaN()), num(1e21), num(0.1), LivePrimitive(Null()), LivePrimitive(Undefined()), LivePrimitive(Bool(true)), LivePrimitive(Bool(false)))
			case "utf16":
				got, err = call(str(UTF16String([]uint16{0xd83d})), str(UTF16String([]uint16{0xde00})), str("é"))
			case "number-receiver":
				got, err = call(num(42), str("a"))
			case "bool-receiver":
				got, err = call(LivePrimitive(Bool(false)), str("a"))
			case "null-receiver":
				got, err = call(LivePrimitive(Null()), str("a"))
			case "undefined-receiver":
				got, err = call(LivePrimitive(Undefined()), tag("a", "A"))
			case "object-receiver-first":
				got, err = call(tag("r", "R"), tag("a", "A"), tag("b", "B"))
			case "arg-order":
				got, err = call(str(""), tag("a", "A"), tag("b", "B"))
			case "symbol-arg-after-effects":
				got, err = call(str(""), tag("a", "A"), sym, tag("b", "B"))
			case "symbol-receiver":
				got, err = call(sym, str("a"))
			case "throw-midway":
				thrower := object(map[string]LiveValue{"toString": native("toString", func() (LiveValue, error) {
					log = append(log, "t.toString")
					return LiveValue{}, r.Coercion.rangeError("x")
				})})
				got, err = call(str(""), tag("a", "A"), thrower, tag("b", "B"))
			case "toPrimitive-hint":
				o := object(nil)
				f, e := r.NativeFunction("p", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
					log = append(log, "hint:"+liveArgument(args, 0).Primitive.Str)
					return num(7), nil
				})
				if e != nil {
					t.Fatal(e)
				}
				if _, e = o.Object.(*LiveOrdinaryObject).DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: LiveValue{Object: f}, Writable: true, Enumerable: true, Configurable: true}); e != nil {
					t.Fatal(e)
				}
				got, err = call(str(""), o)
			case "array-arg":
				inner, _ := r.newArray([]LiveValue{num(2), num(3)})
				outer, _ := r.newArray([]LiveValue{num(1), inner})
				got, err = call(str(""), outer, object(nil))
			case "object-toString-returns-object":
				got, err = call(str(""), object(map[string]LiveValue{
					"toString": native("toString", func() (LiveValue, error) { log = append(log, "ts"); return object(nil), nil }),
					"valueOf":  native("valueOf", func() (LiveValue, error) { log = append(log, "vo"); return str("v"), nil }),
				}))
			case "apply-list":
				list, _ := r.newArray([]LiveValue{str("/x"), str("/r")})
				apply, _ := r.FunctionPrototype.Get(str("apply"))
				got, err = apply.Object.(LiveCallable).Call(LiveValue{Object: concat}, []LiveValue{str("p"), list})
			case "not-constructor":
				got, err = concat.Construct([]LiveValue{str("a")})
			default:
				t.Fatalf("unreconstructed case %s", want.Name)
			}
			gotError := ""
			if err != nil {
				var thrown *LiveThrown
				if !errors.As(err, &thrown) {
					t.Fatalf("Go boundary error instead of JS throw: %v", err)
				}
				name, e := thrown.Value.Object.Get(str("name"))
				if e != nil {
					t.Fatal(e)
				}
				gotError = name.Primitive.Str
			}
			if gotError != want.Error || !reflect.DeepEqual(log, want.Log) {
				t.Fatalf("error/log %q %v, want %q %v", gotError, log, want.Error, want.Log)
			}
			if want.Result != nil && !reflect.DeepEqual(UTF16Units(got.Primitive.Str), want.Result.Units) {
				t.Fatalf("units %v, want %v", UTF16Units(got.Primitive.Str), want.Result.Units)
			}
		})
	}
}
