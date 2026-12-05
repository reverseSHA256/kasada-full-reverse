package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
)

type enumerationFixtureObject struct {
	*callTestObject
	keys       []LiveValue
	properties map[string]bool // presence plus enumerability, without Get effects
}

func (o *enumerationFixtureObject) OrdinaryOwnKeys() ([]LiveValue, error) { return o.keys, nil }
func (o *enumerationFixtureObject) OrdinaryOwnEnumerable(key LiveValue) (bool, bool, error) {
	enumerable, exists := o.properties[key.Primitive.Str]
	return exists, enumerable, nil
}

type enumerationFixtureArray struct {
	*callTestObject
	get func(LiveValue) (LiveValue, error)
}

func (a *enumerationFixtureArray) Get(key LiveValue) (LiveValue, error) { return a.get(key) }

func executeEnumerationFixture(mode string, plan LiveEnumerationPlan) map[string]any {
	events := []string{}
	object := func(keys ...string) *enumerationFixtureObject {
		o := &enumerationFixtureObject{callTestObject: &callTestObject{values: map[string]LiveValue{}}, properties: map[string]bool{}}
		for _, key := range keys {
			o.keys = append(o.keys, LivePrimitive(String(key)))
			o.properties[key] = true
		}
		return o
	}
	parent := object("inherited")
	input := object("2", "b", "a")
	input.prototype = LiveValue{Object: parent}
	value := LiveValue{Object: input}
	switch mode {
	case "null":
		value = LivePrimitive(Null())
	case "undefined":
		value = LivePrimitive(Undefined())
	case "number":
		value = LivePrimitive(Number(7))
	case "empty":
		value = LiveValue{Object: object()}
	case "string":
		value = LivePrimitive(String("A🙂B"))
	case "nonenum-shadow":
		parent = object("hidden", "shown")
		input = object("hidden", "own")
		input.properties["hidden"] = false
		input.prototype = LiveValue{Object: parent}
		value = LiveValue{Object: input}
	case "symbols":
		input = object("visible")
		input.keys = append(input.keys, LiveValue{Symbol: NewLiveSymbol("hidden")})
		value = LiveValue{Object: input}
	case "integer-order":
		value = LiveValue{Object: object("2", "10", "b", "a", "01")}
	}
	var keys any
	var elements []string
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			events = append(events, "read:"+kind)
			if mode == "reader-throw" {
				return LiveValue{}, callSentinel()
			}
			return value, nil
		},
		Store: func(_ LiveValue) error {
			events = append(events, "store")
			keys = append([]string{}, elements...)
			if mode == "store-throw" {
				return callSentinel()
			}
			return nil
		},
		ForIn: func(value LiveValue) (LiveForInIterator, error) {
			if value.Object == nil && !liveNullish(value) {
				boxed := object()
				if value.Primitive.Kind == KindString {
					for i := range UTF16Units(value.Primitive.Str) {
						key := strconv.Itoa(i)
						boxed.keys = append(boxed.keys, LivePrimitive(String(key)))
						boxed.properties[key] = true
					}
				}
				value = LiveValue{Object: boxed}
			}
			return LiveOrdinaryForIn(value)
		},
		Literal: func(array bool) (LiveValue, error) {
			if !array {
				return LiveValue{}, fmt.Errorf("expected an array literal")
			}
			a := &enumerationFixtureArray{callTestObject: &callTestObject{values: map[string]LiveValue{}}}
			push := &callTestObject{call: func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
				if receiver.Object != a {
					return LiveValue{}, fmt.Errorf("push receiver changed")
				}
				key := args[0].Primitive.Str
				if mode == "push-getter" || mode == "push-mutates-input" {
					events = append(events, "push:"+key)
				}
				if mode == "push-mutates-input" {
					delete(parent.properties, "inherited")
				}
				if mode == "push-getter" {
					key = "changed:" + key
				}
				elements = append(elements, key)
				return LivePrimitive(Number(float64(len(elements)))), nil
			}}
			a.get = func(key LiveValue) (LiveValue, error) {
				if key.Primitive.Str != "push" {
					return LiveValue{}, fmt.Errorf("unexpected literal property")
				}
				if mode == "push-getter" || mode == "push-mutates-input" || mode == "push-throw" {
					events = append(events, "get:push")
				}
				if mode == "push-throw" {
					return LiveValue{}, callSentinel()
				}
				return LiveValue{Object: push}, nil
			}
			return LiveValue{Object: a}, nil
		},
	}
	err := plan.Execute(h)
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	return map[string]any{"opcode": 52, "mode": mode, "events": events, "keys": keys, "error": errorText, "returned": "undefined:undefined"}
}

func TestLiveEnumerationMatchesOriginalRuntimes(t *testing.T) {
	b, err := os.ReadFile("testdata/liveenumeration-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 1 || fixture.Handlers[0].Opcode != 52 {
		t.Fatal("expected source-bound enumeration handler")
	}
	handler := fixture.Handlers[0]
	plan, ok := CompileLiveEnumeration(handler.Source)
	if !ok {
		t.Fatal("missing enumeration plan")
	}
	unified, ok := CompileLiveHandler(handler.Source)
	if !ok || unified.Family() != "enumeration-with-host" {
		t.Fatal("missing unified enumeration plan")
	}
	if len(handler.Cases) != 15 {
		t.Fatal("expected 15 original enumeration cases")
	}
	for _, want := range handler.Cases {
		mode := want["mode"].(string)
		t.Run(mode, func(t *testing.T) {
			got := executeEnumerationFixture(mode, plan)
			b, _ := json.Marshal(got)
			var normalized map[string]any
			_ = json.Unmarshal(b, &normalized)
			if !reflect.DeepEqual(normalized, want) {
				wb, _ := json.Marshal(want)
				t.Fatalf("Go: %s\nOriginal: %s", b, wb)
			}
		})
	}
}
