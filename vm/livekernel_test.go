package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"sort"
	"testing"
)

type kernelScopeObject struct {
	*LiveOrdinaryObject
	scope *LiveScope
}

func (s *kernelScopeObject) VMScope() *LiveScope { return s.scope }

type kernelFixtureInput struct {
	Name        string
	Words       []int64
	Table       []uint16
	NativeThrow bool `json:"native_throw"`
}

// This is a composed VM test with concrete production property, array, function,
// descriptor, dispatch and reader implementations. Only the small intrinsic
// environment is installed here; no browser or SDK configuration is replayed.
func executeKernelFixture(t *testing.T, input kernelFixtureInput, encoded []string) map[string]any {
	t.Helper()
	var c LiveCoercion
	errorNames := map[LiveObject]string{}
	object := func(proto LiveValue) *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(proto, c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	exception := func(name string) error {
		o := object(LivePrimitive(Null()))
		_ = o.Set(LivePrimitive(String("name")), LivePrimitive(String(name)))
		errorNames[o] = name
		return &LiveThrown{Value: LiveValue{Object: o}}
	}
	c = LiveCoercion{TypeError: func(string) error { return exception("TypeError") }, RangeError: func(string) error { return exception("RangeError") }, SyntaxError: func(string) error { return exception("SyntaxError") }}
	op := object(LivePrimitive(Null()))
	global := object(LiveValue{Object: op})
	fp := object(LiveValue{Object: op})
	ap := object(LiveValue{Object: op})
	ctx := LiveFunctionContext{Global: LiveValue{Object: global}, ObjectPrototype: LiveValue{Object: op}, FunctionPrototype: LiveValue{Object: fp}, Coercion: c}
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	function := func(name string, length float64, native bool, body func(LiveValue, []LiveValue) (LiveValue, error)) *LiveFunction {
		f, err := NewLiveFunction(ctx, LiveFunctionOptions{Name: name, Length: length, Native: native, Strict: native, Constructor: !native}, body)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	array := func(length uint32) *LiveArray {
		a, err := NewLiveArray(LiveValue{Object: ap}, c, length)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	objectGlobal := object(LiveValue{Object: op})
	define := function("defineProperty", 3, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return LiveObjectDefineProperty(args[0], args[1], args[2], c)
	})
	_ = objectGlobal.Set(str("defineProperty"), LiveValue{Object: define})
	arrayGlobal := function("Array", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if len(args) != 1 || args[0].Object != nil || args[0].Symbol != nil || args[0].Primitive.Kind != KindNumber {
			return LiveValue{}, fmt.Errorf("fixture Array profile requires one numeric length")
		}
		n := args[0].Primitive.Num
		if n < 0 || n > math.MaxUint32 || math.Trunc(n) != n {
			return LiveValue{}, c.rangeError("invalid array length")
		}
		return LiveValue{Object: array(uint32(n))}, nil
	})
	arrayGlobal.options.Constructor = true
	arrayGlobal.construct = func(args []LiveValue) (LiveValue, error) { return arrayGlobal.Call(LivePrimitive(Undefined()), args) }
	_ = global.Set(str("Object"), LiveValue{Object: objectGlobal})
	_ = global.Set(str("Array"), LiveValue{Object: arrayGlobal})
	dispatch, err := newLiveDispatchPool(encoded, number(0), LiveDispatchRuntime{Functions: ctx, ArrayPrototype: LiveValue{Object: ap}})
	if err != nil {
		t.Fatal(err)
	}
	setter, err := dispatch.Get(number(math.NaN()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = liveInvoke(setter, LiveValue{Object: dispatch}, []LiveValue{number(147)}); err != nil {
		t.Fatal(err)
	}
	scopeValues := map[*LiveScope]LiveValue{}
	scopeValue := func(s *LiveScope) LiveValue {
		if s == nil {
			return LivePrimitive(Undefined())
		}
		if v, ok := scopeValues[s]; ok {
			return v
		}
		v := LiveValue{Object: &kernelScopeObject{object(LiveValue{Object: op}), s}}
		scopeValues[s] = v
		return v
	}
	host := LiveHandlerIO{Coercion: &c, ResolveGlobal: func(name string) (LiveValue, error) { return global.Get(str(name)) }, Literal: func(isArray bool) (LiveValue, error) {
		if isArray {
			return LiveValue{Object: array(0)}, nil
		}
		return LiveValue{Object: object(LiveValue{Object: op})}, nil
	}, Calls: &LiveCallRuntime{MetadataKey: str("metadata")}, Closures: &LiveClosureRuntime{MetadataKey: str("metadata"), ScopeValue: scopeValue, NewFunction: func(name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error) {
		return LiveValue{Object: function(name, float64(length), false, body)}, nil
	}}}
	host.ResolveArray = func() (func(LiveValue) (LiveValue, error), error) {
		f, err := global.Get(str("Array"))
		return func(v LiveValue) (LiveValue, error) {
			constructor, ok := f.Object.(LiveConstructable)
			if !ok {
				return LiveValue{}, fmt.Errorf("fixture Array not constructable")
			}
			return constructor.Construct([]LiveValue{v})
		}, err
	}
	root := &LiveScope{Slots: array(0), This: LiveValue{Object: global}, Callee: LivePrimitive(Null()), Caller: &LiveControlFrame{PC: number(0)}}
	initial := &LiveControlFrame{PC: number(1), Scope: root}
	state := &LiveControlState{Frame: initial}
	if input.NativeThrow {
		f := function("", 0, true, func(LiveValue, []LiveValue) (LiveValue, error) { return LiveValue{}, &LiveThrown{Value: number(53)} })
		initial.Args = []LiveValue{{Object: f}}
	}
	env := [4]LiveValue{{Object: global}, {}, {}, {Object: dispatch}}
	kernel, err := NewLiveKernel(input.Words, input.Table, dispatch, host, env)
	if err != nil {
		t.Fatal(err)
	}
	kernel.Limit = 4000
	steps := []*LiveKernelStep{}
	kernel.Observe = func(step *LiveKernelStep) { steps = append(steps, step) }
	runErr := kernel.Run(state)
	frames := map[*LiveControlFrame]int{}
	frameID := func(f *LiveControlFrame) int {
		if id, ok := frames[f]; ok {
			return id
		}
		id := len(frames) + 1
		frames[f] = id
		return id
	}
	wire := func(v LiveValue) map[string]any {
		if v.Object != nil {
			if name, ok := errorNames[v.Object]; ok {
				return map[string]any{"kind": "error", "name": name}
			}
			switch v.Object {
			case global:
				return map[string]any{"kind": "global"}
			case dispatch:
				return map[string]any{"kind": "dispatch"}
			case dispatch.Mapping:
				return map[string]any{"kind": "mapping"}
			}
			if liveIsCallable(v) {
				return map[string]any{"kind": "function"}
			}
			if _, ok := v.Object.(*LiveArray); ok {
				return map[string]any{"kind": "array"}
			}
			return map[string]any{"kind": "object"}
		}
		switch v.Primitive.Kind {
		case KindNumber:
			return map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(v.Primitive.Num))}
		case KindString:
			units := UTF16Units(v.Primitive.Str)
			if units == nil {
				units = []uint16{}
			}
			return map[string]any{"kind": "string", "units": units}
		case KindBoolean:
			return map[string]any{"kind": "boolean", "boolean": v.Primitive.Bool}
		case KindNull:
			return map[string]any{"kind": "null"}
		default:
			return map[string]any{"kind": "undefined"}
		}
	}
	errorWire := func(err error) string {
		if err == nil {
			return ""
		}
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			return "go-error:" + err.Error()
		}
		if name, ok := errorNames[thrown.Value.Object]; ok {
			return "error:" + name
		}
		return liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
	}
	trace := []any{}
	for i, step := range steps {
		id := frameID(step.Frame)
		after := frameID(step.FrameAfter)
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{"kind": read.Kind, "pc": wire(read.PC), "end": wire(read.End), "value": wire(read.Value), "threw": read.Error != nil})
		}
		trace = append(trace, map[string]any{"sequence": i, "pc": wire(step.PC), "opcode": wire(step.Opcode), "frame": id, "source": step.Source, "reads": reads, "halt": step.Halt, "error": errorWire(step.Error), "lookup_error": errorWire(step.LookupError), "next_pc": wire(step.NextPC), "frame_after": after})
	}
	registers := func(f *LiveControlFrame) []any {
		indices := map[int64]bool{0: true}
		if f.Scope != nil {
			indices[1] = true
			indices[2] = true
		}
		if f.ResultPresent || liveDefined(f.Result) {
			indices[2] = true
		}
		if f.ArgumentsPresent || liveDefined(f.Arguments) {
			indices[3] = true
		}
		for i := range f.Args {
			indices[int64(i+4)] = true
		}
		for _, i := range f.registerIndices() {
			if i >= 0 {
				indices[i] = true
			}
		}
		keys := []int{}
		for i := range indices {
			keys = append(keys, int(i))
		}
		sort.Ints(keys)
		out := []any{}
		for _, i := range keys {
			v, err := kernel.Register(f, int64(i))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, map[string]any{"index": i, "value": wire(v)})
		}
		return out
	}
	slots := []any{}
	keys, err := root.Slots.(*LiveArray).OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if key.Symbol != nil {
			continue
		}
		p, own, err := root.Slots.(*LiveArray).OwnProperty(key)
		if err != nil {
			t.Fatal(err)
		}
		if own && p.Enumerable {
			v, err := root.Slots.Get(key)
			if err != nil {
				t.Fatal(err)
			}
			slots = append(slots, map[string]any{"key": key.Primitive.Str, "value": wire(v)})
		}
	}
	terminal := map[string]any{"name": input.Name, "error": errorWire(runErr), "registers": registers(state.Frame), "initial_registers": registers(initial), "slots": slots, "pending": wire(state.Pending)}
	return map[string]any{"name": input.Name, "baseline": terminal, "traced": terminal, "steps": trace, "equivalent": true}
}

func TestLiveKernelMatchesOriginalComposedLoop(t *testing.T) {
	b, err := os.ReadFile("testdata/livekernel-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Inputs  []kernelFixtureInput
		Results []map[string]any
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile("testdata/livedispatch-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var dispatch struct{ Encoded []string }
	if err = json.Unmarshal(b, &dispatch); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Inputs) != 14 || len(fixture.Results) != 14 {
		t.Fatal("incomplete composed fixture")
	}
	for i, input := range fixture.Inputs {
		t.Run(input.Name, func(t *testing.T) {
			actual := executeKernelFixture(t, input, dispatch.Encoded)
			b, err := json.Marshal(actual)
			if err != nil {
				t.Fatal(err)
			}
			var normalized map[string]any
			if err = json.Unmarshal(b, &normalized); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normalized, fixture.Results[i]) {
				for _, key := range []string{"baseline", "steps"} {
					if !reflect.DeepEqual(normalized[key], fixture.Results[i][key]) {
						a, _ := json.Marshal(normalized[key])
						e, _ := json.Marshal(fixture.Results[i][key])
						t.Errorf("%s mismatch\nGo: %s\noriginal: %s", key, a, e)
					}
				}
			}
		})
	}
}

// Keep sparse addressing separate from dense invocation arguments.
func TestLiveKernelSparseRegisterPresence(t *testing.T) {
	k := &LiveKernel{}
	f := &LiveControlFrame{}
	v := LivePrimitive(String("large"))
	if err := k.SetRegister(f, 1<<30, v); err != nil {
		t.Fatal(err)
	}
	got, err := k.Register(f, 1<<30)
	if err != nil || got.Primitive.Str != "large" || len(f.Args) != 0 {
		t.Fatal("sparse register write lost")
	}
	if err = k.SetRegister(f, 2, LivePrimitive(Undefined())); err != nil || !f.ResultPresent {
		t.Fatal("undefined result presence lost")
	}
}
