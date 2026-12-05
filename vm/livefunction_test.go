package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Native function/prototype objects and descriptor processing use production
// Go implementations. The nested VM runner and global registry remain explicit
// controlled boundaries; this is not an independent application run.
func executeFunctionFixture(t *testing.T, op int, mode string, plan LiveClosurePlan) map[string]any {
	t.Helper()
	events, frames := []string{}, []any{}
	states := map[*LiveControlState]bool{}
	c := LiveCoercion{TypeError: func(string) error { return &LiveThrown{Value: LivePrimitive(String("TypeError"))} }}
	object := func(proto LiveValue) *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(proto, c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	objectPrototype := object(LivePrimitive(Null()))
	functionPrototype := object(LiveValue{Object: objectPrototype})
	global, subject, returnedObject, alternate, rootValue := object(LiveValue{Object: objectPrototype}), object(LiveValue{Object: objectPrototype}), object(LiveValue{Object: objectPrototype}), object(LiveValue{Object: objectPrototype}), object(LiveValue{Object: objectPrototype})
	context := LiveFunctionContext{Global: LiveValue{Object: global}, ObjectPrototype: LiveValue{Object: objectPrototype}, FunctionPrototype: LiveValue{Object: functionPrototype}, Coercion: c}
	newFunction := func(name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error) {
		f, err := NewLiveFunction(context, LiveFunctionOptions{Name: name, Length: float64(length), Constructor: true}, body)
		return LiveValue{Object: f}, err
	}
	var created *LiveFunction
	receiverName := func(value LiveValue) string {
		if value.Object == global {
			return "global"
		}
		if value.Object == subject {
			return "subject"
		}
		if value.Object != nil {
			p, ok := value.Object.(LivePrototypeObject)
			if !ok {
				return "object"
			}
			prototype, err := p.GetPrototypeOf()
			if err != nil {
				t.Fatal(err)
			}
			functionPrototype, err := created.Get(LivePrimitive(String("prototype")))
			if err != nil {
				t.Fatal(err)
			}
			same, err := liveStrictEqual(prototype, functionPrototype)
			if err != nil {
				t.Fatal(err)
			}
			if same {
				return "instance"
			}
			if prototype.Object == objectPrototype {
				return "object-prototype"
			}
			return "object"
		}
		return typeOf(value.Primitive)
	}
	wire := func(value LiveValue) string {
		if value.Object != nil && value.Object == created {
			return "function-self"
		}
		if value.Object == returnedObject {
			return "returned-object"
		}
		if value.Object != nil {
			return receiverName(value)
		}
		return ordinaryWire(value)
	}
	slots, err := NewLiveArray(LiveValue{Object: objectPrototype}, c, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := &LiveScope{Slots: slots}
	state := &LiveControlState{Frame: &LiveControlFrame{PC: LivePrimitive(Number(17)), Scope: root, Result: LivePrimitive(String("old"))}}
	objectGlobal := object(LiveValue{Object: objectPrototype})
	define, err := NewLiveFunction(context, LiveFunctionOptions{Name: "defineProperty", Length: 3, Strict: true, Native: true}, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return LiveObjectDefineProperty(args[0], args[1], args[2], c)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = objectGlobal.DefineOwnProperty(LivePrimitive(String("defineProperty")), LiveProperty{Value: LiveValue{Object: define}, Writable: true, Configurable: true}); err != nil {
		t.Fatal(err)
	}
	args := []LiveValue{LivePrimitive(Number(100)), LivePrimitive(String("named")), LivePrimitive(Number(2))}
	position, depth := 0, 0
	h := LiveHandlerIO{
		Read: func(string) (LiveValue, error) {
			events = append(events, "read:value")
			if position >= len(args) {
				return LiveValue{}, fmt.Errorf("function fixture underflow")
			}
			v := args[position]
			position++
			return v, nil
		},
		Store: func(value LiveValue) error {
			events = append(events, "store:function")
			var ok bool
			created, ok = value.Object.(*LiveFunction)
			if !ok {
				return fmt.Errorf("closure did not create a concrete Go function")
			}
			return nil
		},
		Scope: func() (*LiveScope, error) { events = append(events, "scope"); return root, nil },
		Literal: func(array bool) (LiveValue, error) {
			if array {
				a, err := NewLiveArray(LiveValue{Object: objectPrototype}, c, 0)
				return LiveValue{Object: a}, err
			}
			return LiveValue{Object: object(LiveValue{Object: objectPrototype})}, nil
		},
		ResolveGlobal: func(name string) (LiveValue, error) {
			if name != "Object" {
				return LiveValue{}, fmt.Errorf("unexpected fixture global %s", name)
			}
			return LiveValue{Object: objectGlobal}, nil
		},
		Closures: &LiveClosureRuntime{MetadataKey: LivePrimitive(String("metadata")), NewFunction: newFunction, ScopeValue: func(scope *LiveScope) LiveValue {
			if scope == root {
				return LiveValue{Object: rootValue}
			}
			return LivePrimitive(Null())
		}, Run: func(inner *LiveControlState) error {
			events = append(events, "vm-run")
			scope := inner.Frame.Scope
			count, err := inner.Frame.Arguments.Object.Get(LivePrimitive(String("length")))
			if err != nil {
				return err
			}
			arguments := []string{}
			for _, value := range inner.Frame.Args {
				arguments = append(arguments, wire(value))
			}
			frames = append(frames, map[string]any{"pc": wire(inner.Frame.PC), "receiver": receiverName(scope.This), "parent": scope.Parent == root, "callee": scope.Callee.Object == created, "argument_count": count.Primitive.Num, "arguments": arguments, "fresh": !states[inner]})
			states[inner] = true
			if mode == "throw" {
				return callSentinel()
			}
			if mode == "reenter" && depth == 0 {
				depth++
				value, err := created.Call(LiveValue{Object: subject}, []LiveValue{LivePrimitive(Number(11))})
				if err != nil {
					return err
				}
				events = append(events, "nested:"+wire(value))
				depth--
			}
			inner.Frame.Result = LivePrimitive(Number(42))
			if mode == "construct-object" || mode == "return-object" {
				inner.Frame.Result = LiveValue{Object: returnedObject}
			}
			return nil
		}},
	}
	err = plan.Execute(h, state, [4]LiveValue{})
	if err == nil && mode == "replace-prototype-object" {
		err = created.Set(LivePrimitive(String("prototype")), LiveValue{Object: alternate})
	}
	if err == nil && mode == "replace-prototype-primitive" {
		err = created.Set(LivePrimitive(String("prototype")), LivePrimitive(Number(5)))
	}
	var result LiveValue
	if err == nil {
		values := []LiveValue{LivePrimitive(Number(7)), LivePrimitive(Number(9))}
		switch {
		case strings.HasPrefix(mode, "construct") || strings.HasPrefix(mode, "replace-prototype"):
			result, err = created.Construct(values)
		case mode == "call-null":
			result, err = created.Call(LivePrimitive(Null()), values)
		case mode == "call-subject":
			result, err = created.Call(LiveValue{Object: subject}, values)
		default:
			result, err = created.Call(LivePrimitive(Undefined()), values)
			if err == nil && mode == "repeat" {
				events = append(events, "first:"+wire(result))
				result, err = created.Call(LiveValue{Object: subject}, []LiveValue{LivePrimitive(Number(11))})
			}
		}
	}
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = wire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	own := func(value LiveValue) []any {
		keys, err := value.Object.(LiveOrdinaryEnumerable).OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		out := []any{}
		for _, key := range keys {
			d, exists, err := value.Object.(LiveOwnPropertyObject).OwnProperty(key)
			if err != nil || !exists {
				t.Fatal("missing concrete function descriptor")
			}
			name := key.Primitive.Str
			p := map[string]any{"key": name, "enumerable": d.Enumerable, "configurable": d.Configurable}
			if d.Accessor {
				p["getter"] = liveIsCallable(d.Getter)
				p["setter"] = liveIsCallable(d.Setter)
			} else {
				v := ""
				switch name {
				case "prototype":
					if d.Value.Object != nil {
						v = "prototype-object"
					} else {
						v = wire(d.Value)
					}
				case "metadata":
					v = "metadata-object"
				default:
					v = wire(d.Value)
				}
				p["value"] = v
				p["writable"] = d.Writable
			}
			out = append(out, p)
		}
		return out
	}
	prototype, err := created.Get(LivePrimitive(String("prototype")))
	if err != nil {
		t.Fatal(err)
	}
	var prototypeOwn any
	if prototype.Object != nil {
		prototypeOwn = own(prototype)
	}
	metadata, err := created.Get(LivePrimitive(String("metadata")))
	if err != nil {
		t.Fatal(err)
	}
	self, err := metadata.Object.Get(LivePrimitive(String("u")))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "frames": frames, "error": errorText, "result": wire(result), "own": own(LiveValue{Object: created}), "prototype": prototypeOwn, "metadata_self": self.Object == created}
}

func TestLiveConcreteFunctionsMatchOriginalClosure(t *testing.T) {
	b, err := os.ReadFile("testdata/livefunctions-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
		RuntimeExceptions []any `json:"runtime_exceptions"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 1 || len(fixture.Handlers[0].Cases) != 12 || len(fixture.RuntimeExceptions) != 24 {
		t.Fatal("incomplete original function cases/shape variants")
	}
	handler := fixture.Handlers[0]
	plan, ok := CompileLiveClosure(handler.Source)
	if !ok {
		t.Fatal("missing source-bound closure")
	}
	for _, want := range handler.Cases {
		mode := want["mode"].(string)
		t.Run(strconv.Itoa(handler.Opcode)+"/"+mode, func(t *testing.T) {
			got := executeFunctionFixture(t, handler.Opcode, mode, plan)
			b, _ := json.Marshal(got)
			var normalized map[string]any
			_ = json.Unmarshal(b, &normalized)
			if !reflect.DeepEqual(normalized, want) {
				wb, _ := json.Marshal(want)
				t.Fatalf("Go: %s\nOriginal Node: %s", b, wb)
			}
		})
	}
}
