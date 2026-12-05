package vm

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strconv"
	"testing"
)

type coercionTestObject struct {
	get func(LiveValue) (LiveValue, error)
}

func (o *coercionTestObject) Get(key LiveValue) (LiveValue, error) { return o.get(key) }
func (o *coercionTestObject) Set(LiveValue, LiveValue) error {
	return fmt.Errorf("unexpected conversion write")
}
func (o *coercionTestObject) Has(LiveValue) (bool, error) {
	return false, fmt.Errorf("unexpected conversion membership")
}

type coercionTestFunction struct {
	coercionTestObject
	call func(LiveValue, []LiveValue) (LiveValue, error)
}

func (f *coercionTestFunction) Call(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	return f.call(receiver, args)
}

func coercionWire(v LiveValue) map[string]any {
	if v.Symbol != nil {
		return map[string]any{"kind": "symbol", "description": v.Symbol.Description()}
	}
	if v.Object != nil {
		kind := "object"
		if liveIsCallable(v) {
			kind = "function"
		}
		return map[string]any{"kind": kind}
	}
	value := v.Primitive
	switch value.Kind {
	case KindNull:
		return map[string]any{"kind": "null"}
	case KindBoolean:
		return map[string]any{"kind": "boolean", "boolean": value.Bool}
	case KindNumber:
		return map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(value.Num))}
	case KindString:
		return map[string]any{"kind": "string", "units": UTF16Units(value.Str)}
	}
	return map[string]any{"kind": "undefined"}
}

func executeCoercionFixture(op int, mode string, plan LiveHandlerPlan) map[string]any {
	events := []string{}
	position, mutation := 0, 0
	var output any
	function := func(call func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		return LiveValue{Object: &coercionTestFunction{call: call}}
	}
	object := func(index int) LiveValue {
		o := &coercionTestObject{}
		o.get = func(key LiveValue) (LiveValue, error) {
			if key.Symbol == LiveToPrimitiveKey().Symbol {
				events = append(events, fmt.Sprintf("get:%d:@@toPrimitive", index))
				if mode == "fallback-number" {
					return LivePrimitive(Null()), nil
				}
				if mode == "noncallable-exotic" {
					return LivePrimitive(Number(1)), nil
				}
				return function(func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
					if receiver.Object != o {
						return LiveValue{}, fmt.Errorf("conversion receiver changed")
					}
					events = append(events, fmt.Sprintf("coerce:%d:%s", index, args[0].Primitive.Str))
					if mode == "left-throw" && index == 0 || mode == "right-throw" && index == 1 {
						return LiveValue{}, callSentinel()
					}
					if mode == "returns-object" {
						return LiveValue{Object: o}, nil
					}
					if mode == "mutates-next-read" {
						mutation = 20
					}
					if mode == "exotic-string" && index == 0 {
						return LivePrimitive(String("x")), nil
					}
					n := 7.
					if index != 0 {
						n = 3
					}
					return LivePrimitive(Number(n)), nil
				}), nil
			}
			name := key.Primitive.Str
			if name != "valueOf" && name != "toString" {
				return LivePrimitive(Undefined()), nil
			}
			events = append(events, fmt.Sprintf("get:%d:%s", index, name))
			return function(func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
				if receiver.Object != o {
					return LiveValue{}, fmt.Errorf("fallback receiver changed")
				}
				events = append(events, fmt.Sprintf("%s:%d", name, index))
				if name == "valueOf" {
					return LiveValue{Object: o}, nil
				}
				value := "7"
				if index != 0 {
					value = "3"
				}
				return LivePrimitive(String(value)), nil
			}), nil
		}
		return LiveValue{Object: o}
	}
	left, right, symbol := object(0), object(1), LiveValue{Symbol: NewLiveSymbol("test")}
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			events = append(events, fmt.Sprintf("read:%s:%d:%d", kind, position, mutation))
			i := position
			position++
			if mode == "reader-throw" && i == 1 {
				return LiveValue{}, callSentinel()
			}
			switch mode {
			case "same-object":
				return left, nil
			case "symbol":
				return symbol, nil
			case "object-null":
				if i == 0 {
					return left, nil
				}
				return LivePrimitive(Null()), nil
			case "object-boolean":
				if i == 0 {
					return left, nil
				}
				return LivePrimitive(Bool(true)), nil
			}
			if i == 0 {
				return left, nil
			}
			if i == 1 {
				return right, nil
			}
			return LivePrimitive(Number(float64(11 + i + mutation))), nil
		},
		Store: func(value LiveValue) error {
			events = append(events, "store")
			output = coercionWire(value)
			return nil
		},
		Coercion: &LiveCoercion{TypeError: func(string) error {
			return &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: "TypeError"}}}
		}},
	}
	_, err := plan.Execute(h, nil, [4]LiveValue{})
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "output": output, "error": errorText, "returned": coercionWire(LivePrimitive(Undefined()))}
}

func TestLiveCoercionMatchesOriginalRuntimes(t *testing.T) {
	b, err := os.ReadFile("testdata/livecoercion-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
		RuntimeRepresentationDifferences []any `json:"runtime_representation_differences"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 71 || len(fixture.RuntimeRepresentationDifferences) != 22 {
		t.Fatal("incomplete coercion observations or missing original NaN representation differences")
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok || plan.Family() != "primitive" {
			t.Fatalf("missing arithmetic plan %d", handler.Opcode)
		}
		for _, want := range handler.Cases {
			count++
			mode := want["mode"].(string)
			t.Run(strconv.Itoa(handler.Opcode)+"/"+mode, func(t *testing.T) {
				got := executeCoercionFixture(handler.Opcode, mode, plan)
				b, _ := json.Marshal(got)
				var normalized map[string]any
				_ = json.Unmarshal(b, &normalized)
				// ECMAScript SameValue treats every NaN payload as the same number.
				// Keep raw original bits in the fixture; compare all other fields exactly.
				goOutput, goOK := normalized["output"].(map[string]any)
				originalOutput, originalOK := want["output"].(map[string]any)
				if goOK && originalOK && goOutput["kind"] == "number" && originalOutput["kind"] == "number" {
					a, errA := strconv.ParseUint(goOutput["bits"].(string), 16, 64)
					b, errB := strconv.ParseUint(originalOutput["bits"].(string), 16, 64)
					if errA == nil && errB == nil && math.IsNaN(math.Float64frombits(a)) && math.IsNaN(math.Float64frombits(b)) {
						goOutput["bits"] = originalOutput["bits"]
					}
				}
				if !reflect.DeepEqual(normalized, want) {
					actual, _ := json.Marshal(normalized)
					wb, _ := json.Marshal(want)
					t.Fatalf("Go: %s\nOriginal: %s", actual, wb)
				}
			})
		}
	}
	if count != 923 {
		t.Fatalf("expected 923 original coercion cases, got %d", count)
	}
}
