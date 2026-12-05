package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strconv"
	"testing"
)

func TestLiveMathImulMatchesOriginal(t *testing.T) {
	raw, err := os.ReadFile("testdata/livemathimul-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Engine, Source string
		Descriptor     struct {
			Name                               string
			Length                             float64
			Writable, Enumerable, Configurable bool
			Constructable                      bool
		}
		Cases []struct {
			Args         []string
			Result       float64
			NegativeZero bool `json:"negative_zero"`
		}
		Coercion []struct {
			Mode, Error string
			Events      []string
			Result      *float64
		}
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Engine == "" || len(fixture.Cases) != 354 || len(fixture.Coercion) != 8 {
		t.Fatal("incomplete original imul observations")
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	property, found, err := r.Math.OwnProperty(key("imul"))
	if err != nil || !found {
		t.Fatalf("Math.imul is absent: %v", err)
	}
	fn, ok := property.Value.Object.(*LiveFunction)
	if !ok {
		t.Fatal("Math.imul is not a native function")
	}
	name, _ := fn.Get(key("name"))
	length, _ := fn.Get(key("length"))
	if name.Primitive.Str != fixture.Descriptor.Name || length.Primitive.Num != fixture.Descriptor.Length ||
		property.Writable != fixture.Descriptor.Writable || property.Enumerable != fixture.Descriptor.Enumerable ||
		property.Configurable != fixture.Descriptor.Configurable || fn.IsConstructor() != fixture.Descriptor.Constructable ||
		fn.FunctionSource() != fixture.Source {
		t.Fatal("Math.imul descriptor or native function shape differs from the original")
	}
	for index, want := range fixture.Cases {
		args := []LiveValue{}
		for _, text := range want.Args {
			bits, err := strconv.ParseUint(text, 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			args = append(args, LivePrimitive(Number(math.Float64frombits(bits))))
		}
		got, err := fn.Call(LivePrimitive(Undefined()), args)
		negativeZero := got.Primitive.Num == 0 && math.Signbit(got.Primitive.Num)
		if err != nil || got.Primitive.Kind != KindNumber || got.Primitive.Num != want.Result || negativeZero != want.NegativeZero {
			t.Fatalf("case %d (%v): got %v, %v; original %v", index, want.Args, got, err, want.Result)
		}
	}
	for _, want := range fixture.Coercion {
		// LiveValue has no BigInt representation. Those two original-only rows
		// document the boundary; this change does not add BigInt support.
		if want.Mode == "left-bigint" || want.Mode == "right-bigint" {
			continue
		}
		t.Run(want.Mode, func(t *testing.T) {
			events := []string{}
			arg := func(label string, n float64, throws bool) LiveValue {
				o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
				if err != nil {
					t.Fatal(err)
				}
				valueOf, err := r.NativeFunction("valueOf", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, label)
					if throws {
						return LiveValue{}, &LiveThrown{Value: LivePrimitive(Number(53))}
					}
					return LivePrimitive(Number(n)), nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if err = o.Set(key("valueOf"), LiveValue{Object: valueOf}); err != nil {
					t.Fatal(err)
				}
				return LiveValue{Object: o}
			}
			args := []LiveValue{arg("left", 4294967295, want.Mode == "left-throws"), arg("right", 5, want.Mode == "right-throws")}
			if want.Mode == "left-symbol" {
				args[0] = LiveValue{Symbol: NewLiveSymbolWithoutDescription()}
			}
			if want.Mode == "right-symbol" {
				args[1] = LiveValue{Symbol: NewLiveSymbolWithoutDescription()}
			}
			if want.Mode == "missing" {
				args = nil
			}
			got, callErr := fn.Call(LivePrimitive(Undefined()), args)
			errorText := ""
			if callErr != nil {
				var thrown *LiveThrown
				if !errors.As(callErr, &thrown) {
					t.Fatal(callErr)
				}
				if thrown.Value.Object != nil {
					n, err := thrown.Value.Object.Get(key("name"))
					if err != nil {
						t.Fatal(err)
					}
					errorText = n.Primitive.Str
				} else {
					errorText = fmt.Sprint(thrown.Value.Primitive.Num)
				}
			}
			if errorText != want.Error || !reflect.DeepEqual(events, want.Events) || want.Result != nil && (got.Primitive.Kind != KindNumber || got.Primitive.Num != *want.Result) {
				t.Fatalf("got %v, %s, %v; original %v, %s, %v", got, errorText, events, want.Result, want.Error, want.Events)
			}
		})
	}
}
