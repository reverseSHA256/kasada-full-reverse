package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestLiveGlobalsMatchOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/liveglobals-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Inputs map[string]struct {
			Method string
			Args   []struct{ Kind, Text, Bits string }
		}
		Handlers []struct {
			Source string
			Cases  []map[string]any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("unsupported globals fixture")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			spec, ok := fixture.Inputs[mode]
			if !ok {
				t.Fatal("missing original global input")
			}
			t.Run(mode, func(t *testing.T) {
				r, err := NewLiveCoreRealm()
				if err != nil {
					t.Fatal(err)
				}
				str := func(s string) LiveValue { return LivePrimitive(String(s)) }
				number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
				events := []string{}
				args := []LiveValue{}
				for i, arg := range spec.Args {
					value := LivePrimitive(Undefined())
					switch arg.Kind {
					case "null":
						value = LivePrimitive(Null())
					case "boolean":
						value = LivePrimitive(Bool(true))
					case "symbol":
						value = LiveValue{Symbol: NewLiveSymbol("arg")}
					case "string", "object-string":
						value = str(arg.Text)
					case "number", "object-number":
						bits, err := strconv.ParseUint(arg.Bits, 16, 64)
						if err != nil {
							t.Fatal(err)
						}
						value = number(math.Float64frombits(bits))
					}
					if strings.HasPrefix(arg.Kind, "object-") || arg.Kind == "throw" {
						index, kind, primitive := i, arg.Kind, value
						o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
						if err != nil {
							t.Fatal(err)
						}
						f, err := r.NativeFunction("[Symbol.toPrimitive]", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
							events = append(events, fmt.Sprintf("convert:%d:%s", index, a[0].Primitive.Str))
							if kind == "throw" {
								return LiveValue{}, &LiveThrown{Value: number(53)}
							}
							return primitive, nil
						})
						if err != nil {
							t.Fatal(err)
						}
						if err = o.Set(LiveToPrimitiveKey(), LiveValue{Object: f}); err != nil {
							t.Fatal(err)
						}
						value = LiveValue{Object: o}
					}
					args = append(args, value)
				}
				list, err := r.arrayValues(args)
				if err != nil {
					t.Fatal(err)
				}
				target, err := r.Global.Get(str(spec.Method))
				if err != nil {
					t.Fatal(err)
				}
				input := []LiveValue{LivePrimitive(Undefined()), target, list}
				cursor := 0
				h := r.HandlerIO()
				h.Store = func(LiveValue) error { return fmt.Errorf("unexpected global fixture destination") }
				h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
				h.Read = func(string) (LiveValue, error) {
					events = append(events, "read:value")
					if cursor >= len(input) {
						return LiveValue{}, fmt.Errorf("global fixture underflow")
					}
					v := input[cursor]
					cursor++
					return v, nil
				}
				state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
				_, runErr := plan.Execute(h, state, [4]LiveValue{})
				returned := LivePrimitive(Undefined())
				errorText := ""
				if runErr == nil {
					returned = state.Frame.Result
				} else {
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
				wire := map[string]any{"kind": liveValueType(returned)}
				if returned.Primitive.Kind == KindNumber {
					if math.IsNaN(returned.Primitive.Num) {
						wire["special"] = "nan"
					} else {
						wire["bits"] = fmt.Sprintf("%016x", math.Float64bits(returned.Primitive.Num))
					}
				} else if returned.Primitive.Kind == KindBoolean {
					wire["value"] = returned.Primitive.Bool
				}
				actual := map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "error": errorText, "result": wire}
				b, err := json.Marshal(actual)
				if err != nil {
					t.Fatal(err)
				}
				var normalized map[string]any
				if err = json.Unmarshal(b, &normalized); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(normalized, expected) {
					e, _ := json.Marshal(expected)
					t.Fatalf("Go %s\nNode %s", b, e)
				}
			})
		}
	}
	if count != 99 {
		t.Fatal("incomplete global fixture", count)
	}
}
