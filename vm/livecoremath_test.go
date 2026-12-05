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

func TestLiveMathMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livemath-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Inputs map[string]struct {
			Method string
			Args   []struct{ Kind, Bits string }
		}
		Handlers []struct {
			Source string
			Cases  []map[string]any
		}
		NativeProfiles map[string][]map[string]any `json:"native_profiles"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("unsupported math fixture source")
		}
		profiles := map[string][]map[string]any{"node-default": handler.Cases, "node-legacy": fixture.NativeProfiles["node-legacy"]}
		for profile, cases := range profiles {
			for _, expected := range cases {
				count++
				mode := expected["mode"].(string)
				spec, ok := fixture.Inputs[mode]
				if !ok {
					t.Fatal("missing math input")
				}
				t.Run(profile+"/"+mode, func(t *testing.T) {
					r, err := NewLiveCoreRealm()
					if err != nil {
						t.Fatal(err)
					}
					r.LegacyMathPow = profile == "node-legacy"
					str := func(s string) LiveValue { return LivePrimitive(String(s)) }
					number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
					events := []string{}
					args := []LiveValue{}
					for i, arg := range spec.Args {
						index := i
						value := LivePrimitive(Undefined())
						if arg.Kind == "symbol" {
							value = LiveValue{Symbol: NewLiveSymbol("arg")}
						} else {
							var decoded LiveValue
							if arg.Bits != "" {
								bits, err := strconv.ParseUint(arg.Bits, 16, 64)
								if err != nil {
									t.Fatal(err)
								}
								decoded = number(math.Float64frombits(bits))
							}
							value = decoded
							if arg.Kind == "object" || arg.Kind == "throw" {
								o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
								if err != nil {
									t.Fatal(err)
								}
								throw := arg.Kind == "throw"
								f, err := r.NativeFunction("valueOf", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
									events = append(events, fmt.Sprintf("convert:%d", index))
									if throw {
										return LiveValue{}, &LiveThrown{Value: number(53)}
									}
									return decoded, nil
								})
								if err != nil {
									t.Fatal(err)
								}
								if err = o.Set(str("valueOf"), LiveValue{Object: f}); err != nil {
									t.Fatal(err)
								}
								value = LiveValue{Object: o}
							}
						}
						args = append(args, value)
					}
					list, err := r.newArray(nil)
					if err != nil {
						t.Fatal(err)
					}
					for i, value := range args {
						if err = list.Object.Set(str(strconv.Itoa(i)), value); err != nil {
							t.Fatal(err)
						}
					}
					target, err := r.Math.Get(str(spec.Method))
					if err != nil {
						t.Fatal(err)
					}
					input := []LiveValue{{Object: r.Math}, target, list}
					position := 0
					h := r.HandlerIO()
					h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
					h.Read = func(string) (LiveValue, error) {
						events = append(events, "read:value")
						if position >= len(input) {
							return LiveValue{}, fmt.Errorf("math fixture underflow")
						}
						v := input[position]
						position++
						return v, nil
					}
					h.Store = func(LiveValue) error { return fmt.Errorf("unexpected math destination") }
					state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
					_, runErr := plan.Execute(h, state, [4]LiveValue{})
					value := LivePrimitive(Undefined())
					if runErr == nil {
						value = state.Frame.Result
					}
					result := map[string]any{"kind": "undefined"}
					if value.Primitive.Kind == KindNumber {
						result = map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(value.Primitive.Num))}
						if math.IsNaN(value.Primitive.Num) {
							result = map[string]any{"kind": "number", "special": "nan"}
						}
					}
					errorText := ""
					if runErr != nil {
						var thrown *LiveThrown
						if !errors.As(runErr, &thrown) {
							errorText = "go-error:" + runErr.Error()
						} else if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
							name, err := thrown.Value.Object.Get(str("name"))
							if err != nil {
								t.Fatal(err)
							}
							errorText = "error:" + name.Primitive.Str
						} else {
							errorText = liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
						}
					}
					actual := map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": position, "result": result, "error": errorText}
					b, err := json.Marshal(actual)
					if err != nil {
						t.Fatal(err)
					}
					var normalized map[string]any
					if err = json.Unmarshal(b, &normalized); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(normalized, expected) {
						a, _ := json.Marshal(normalized)
						e, _ := json.Marshal(expected)
						t.Errorf("Go %s\nNode %s", a, e)
					}
				})
			}
		}
	}
	if count != 942 {
		t.Fatal("incomplete native math fixture")
	}
}
