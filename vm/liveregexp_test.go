package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func regexpWire(v LiveValue) map[string]any {
	if v.Object != nil {
		return map[string]any{"kind": liveValueType(v)}
	}
	if v.Symbol != nil {
		return map[string]any{"kind": "symbol"}
	}
	switch v.Primitive.Kind {
	case KindString:
		return map[string]any{"kind": "string", "units": UTF16Units(v.Primitive.Str)}
	case KindNumber:
		return map[string]any{"kind": "number", "value": v.Primitive.Num}
	case KindBoolean:
		return map[string]any{"kind": "boolean", "value": v.Primitive.Bool}
	case KindNull:
		return map[string]any{"kind": "null"}
	default:
		return map[string]any{"kind": "undefined"}
	}
}

func regexpDescribe(t *testing.T, v LiveValue) any {
	t.Helper()
	a, ok := v.Object.(*LiveArray)
	if !ok {
		return regexpWire(v)
	}
	values := []any{}
	length, _, err := a.OwnProperty(LivePrimitive(String("length")))
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < uint32(length.Value.Primitive.Num); i++ {
		p, present, err := a.OwnProperty(LivePrimitive(String(strconv.FormatUint(uint64(i), 10))))
		if err != nil {
			t.Fatal(err)
		}
		if !present || p.Accessor {
			values = append(values, map[string]any{"kind": "hole"})
		} else {
			values = append(values, regexpDescribe(t, p.Value))
		}
	}
	out := map[string]any{"kind": "array", "values": values}
	for _, key := range []string{"index", "input", "groups", "indices"} {
		p, present, err := a.OwnProperty(LivePrimitive(String(key)))
		if err != nil {
			t.Fatal(err)
		}
		if !present || p.Accessor {
			continue
		}
		if key == "groups" && liveDefined(p.Value) {
			named := map[string]any{}
			keys, err := p.Value.Object.(LiveOrdinaryEnumerable).OrdinaryOwnKeys()
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range keys {
				v, err := p.Value.Object.Get(k)
				if err != nil {
					t.Fatal(err)
				}
				named[k.Primitive.Str] = regexpWire(v)
			}
			out[key] = named
		} else {
			out[key] = regexpDescribe(t, p.Value)
		}
	}
	return out
}

func executeRegExpFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undef := LivePrimitive(Undefined())
	object := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	function := func(name string, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	set := func(o, key, value LiveValue) {
		if err := o.Object.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	get := func(o LiveValue, key string) LiveValue {
		v, err := o.Object.Get(str(key))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	accessor := func(o, key LiveValue, body func(LiveValue, []LiveValue) (LiveValue, error)) {
		_, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(key, LiveProperty{Accessor: true, Getter: function("get", body), Configurable: true, Enumerable: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	regex := func(pattern, flags string) LiveValue {
		v, err := r.RegExp.Construct([]LiveValue{str(pattern), str(flags)})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	events := []any{}
	outputs := []any{}
	consumed := 0
	conversion := func(label string, value LiveValue) LiveValue {
		o := object()
		set(o, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, label+":"+args[0].Primitive.Str)
			return value, nil
		}))
		return o
	}
	throw53 := func() (LiveValue, error) { return LiveValue{}, &LiveThrown{Value: number(53)} }
	callback := function("callback", func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, "callback:"+liveValueType(receiver))
		if mode == "replace-function-throws" {
			return throw53()
		}
		wired := []any{}
		for _, v := range args {
			wired = append(wired, regexpWire(v))
		}
		events = append(events, map[string]any{"args": wired})
		if mode == "replace-function" {
			return conversion("callback-result", str("X")), nil
		}
		return str("X"), nil
	})
	var input []LiveValue
	rx := undef
	repeat := 1
	if op == 122 {
		pattern, flags := str("a"), str("")
		switch mode {
		case "construct-empty":
			pattern, flags = undef, undef
		case "construct-source":
			pattern, flags = str("a/b\n"), str("ig")
		case "construct-unicode":
			pattern, flags = str("😀"), str("u")
		case "construct-invalid-pattern":
			pattern = str("[")
		case "construct-duplicate-flags":
			flags = str("gg")
		case "construct-invalid-flags":
			flags = str("z")
		case "construct-symbol":
			pattern = LiveValue{Symbol: NewLiveSymbol("pattern")}
		case "construct-coercion":
			pattern, flags = conversion("pattern", str("a")), conversion("flags", str("g"))
		case "construct-flags-throw":
			pattern = str("[")
			flags = object()
			set(flags, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				events = append(events, "flags:"+args[0].Primitive.Str)
				return throw53()
			}))
		case "construct-clone", "construct-clone-flags":
			pattern = regex("a", "gi")
			set(pattern, str("lastIndex"), number(5))
			flags = undef
			if mode == "construct-clone-flags" {
				flags = str("m")
			}
		case "construct-custom-match":
			pattern = object()
			set(pattern, LiveMatchKey(), LivePrimitive(Bool(true)))
			accessor(pattern, str("source"), func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "source:get")
				return str("a"), nil
			})
			accessor(pattern, str("flags"), func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "flags:get")
				return str("g"), nil
			})
			flags = undef
		default:
			t.Fatal("unknown constructor case", mode)
		}
		input = []LiveValue{pattern, flags}
	} else {
		receiver, target, args := str("abc abc"), get(LiveValue{Object: r.StringPrototype}, "replace"), []LiveValue{str("bc"), str("X")}
		switch mode {
		case "replace-simple":
		case "replace-no-match":
			args[0] = str("z")
		case "replace-empty-search":
			args[0] = str("")
		case "replace-tokens":
			args[1] = str("[$$][$&][$`][$'][$1][$01]")
		case "replace-surrogate":
			receiver = str("😀")
			args[0] = str(UTF16String([]uint16{0xd83d}))
		case "replace-undefined":
			receiver = str("a undefined b")
			args = []LiveValue{undef, undef}
		case "replace-symbol":
			args = []LiveValue{str("z"), {Symbol: NewLiveSymbol("replacement")}}
		case "replace-no-match-coercion":
			args = []LiveValue{str("z"), conversion("replacement", str("X"))}
		case "replace-receiver-object":
			receiver = conversion("receiver", str("abc"))
		case "replace-search-object":
			args[0] = conversion("search", str("bc"))
		case "replace-function", "replace-function-throws":
			args[1] = callback
		case "replace-symbol-hook":
			receiver = conversion("receiver", str("abc"))
			search := object()
			set(search, LiveReplaceKey(), function("[Symbol.replace]", func(this LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, fmt.Sprintf("hook:%t:%t", this.Object == search.Object, a[0].Object == receiver.Object))
				return number(73), nil
			}))
			args[0] = search
		case "replace-symbol-getter", "replace-invalid-hook", "replace-null-receiver":
			search := object()
			accessor(search, LiveReplaceKey(), func(LiveValue, []LiveValue) (LiveValue, error) {
				if mode == "replace-null-receiver" {
					events = append(events, "unexpected-hook:get")
					return throw53()
				}
				events = append(events, "hook:get")
				if mode == "replace-invalid-hook" {
					return number(7), nil
				}
				return function("hook", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "hook:invoke")
					return str("custom"), nil
				}), nil
			})
			args[0] = search
			if mode == "replace-null-receiver" {
				receiver = LivePrimitive(Null())
			}
		case "replace-regex-first", "replace-regex-global":
			receiver = str("ab ab")
			flags := ""
			if mode == "replace-regex-global" {
				flags = "g"
			}
			rx = regex("b", flags)
			args[0] = rx
		case "replace-regex-captures", "replace-regex-named", "replace-regex-function":
			receiver = str("a ab")
			pattern := "(a)(b)?"
			replacement := str("$2:$1:$&:$$")
			if mode == "replace-regex-named" {
				pattern = "(?<name>a)(b)?"
				replacement = str("$<name>:$2")
			}
			if mode == "replace-regex-function" {
				replacement = callback
			}
			rx = regex(pattern, "g")
			args = []LiveValue{rx, replacement}
		case "replace-regex-zero", "replace-regex-unicode-zero":
			receiver = str("😀")
			flags := "g"
			if mode == "replace-regex-unicode-zero" {
				flags = "gu"
			}
			rx = regex("(?:)", flags)
			args = []LiveValue{rx, str("-")}
		default:
			rx = regex("a", "")
			target = get(LiveValue{Object: r.RegExpPrototype}, "test")
			args = []LiveValue{str("a")}
			switch mode {
			case "test-empty":
				rx = regex("^$", "")
				args[0] = str("")
			case "test-nonempty":
				rx = regex("^$", "")
				args[0] = str("abc")
			case "test-multiline":
				rx = regex("^b", "m")
				args[0] = str("a\nb")
			case "test-dot-line":
				rx = regex(".", "")
				args[0] = str("\r")
			case "test-dotall":
				rx = regex(".", "s")
				args[0] = str("\r")
			case "test-ignorecase":
				rx = regex("a", "i")
				args[0] = str("A")
			case "test-global-repeat":
				rx = regex("a", "g")
				repeat = 3
			case "test-sticky-pass":
				rx = regex("a", "y")
				set(rx, str("lastIndex"), number(1))
				args[0] = str("ba")
			case "test-sticky-fail":
				rx = regex("a", "y")
				args[0] = str("ba")
			case "test-global-past-end":
				rx = regex("a", "g")
				set(rx, str("lastIndex"), number(9))
			case "test-lastIndex-object", "test-lastIndex-throws":
				index := object()
				set(index, str("valueOf"), function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "index:convert")
					if mode == "test-lastIndex-throws" {
						return throw53()
					}
					return number(8), nil
				}))
				set(rx, str("lastIndex"), index)
			case "test-readonly-index":
				rx = regex("a", "g")
				ok, err := liveApplyPropertyUpdate(rx.Object.(LiveOwnPropertyObject), str("lastIndex"), LivePropertyUpdate{HasWritable: true})
				if err != nil || !ok {
					t.Fatal(ok, err)
				}
			case "test-exec-override", "test-exec-null", "test-exec-primitive":
				if mode == "test-exec-override" {
					rx = object()
				}
				set(rx, str("exec"), function("exec", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
					events = append(events, "exec:"+a[0].Primitive.Str)
					if mode == "test-exec-null" {
						return LivePrimitive(Null()), nil
					}
					if mode == "test-exec-primitive" {
						return number(7), nil
					}
					return object(), nil
				}))
			case "test-generic-invalid":
				rx = object()
				set(rx, str("exec"), number(7))
				args[0] = conversion("input", str("a"))
			case "test-input-coercion":
				args[0] = conversion("input", str("a"))
			case "exec-captures":
				rx = regex("(a)(b)?", "")
			case "exec-named-indices":
				rx = regex("(?<name>a)(b)?", "dg")
			case "exec-dot-astral":
				rx = regex(".", "")
				args[0] = str("😀")
			case "exec-dot-unicode":
				rx = regex(".", "u")
				args[0] = str("😀")
			case "exec-mid-surrogate":
				rx = regex(".", "uy")
				args[0] = str("😀")
				set(rx, str("lastIndex"), number(1))
			case "exec-backreference":
				rx = regex(`(a)\1`, "")
				args[0] = str("aa")
			case "exec-lookbehind":
				rx = regex("(?<=a)b", "")
				args[0] = str("ab")
			default:
				t.Fatal("unknown RegExp case", mode)
			}
			if strings.HasPrefix(mode, "exec-") {
				target = get(LiveValue{Object: r.RegExpPrototype}, "exec")
			}
			receiver = rx
		}
		list, err := r.arrayValues(args)
		if err != nil {
			t.Fatal(err)
		}
		input = []LiveValue{receiver, target, list}
	}
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	cursor := 0
	returned := undef
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		consumed++
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("fixture underflow")
		}
		v := input[cursor]
		cursor++
		return v, nil
	}
	h.Store = func(v LiveValue) error {
		events = append(events, "store")
		outputs = append(outputs, regexpWire(v))
		returned = v
		return nil
	}
	state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
	observations := []any{}
	errorText := ""
	for attempt := 0; attempt < repeat; attempt++ {
		cursor = 0
		_, err := plan.Execute(h, state, [4]LiveValue{})
		if err != nil {
			var thrown *LiveThrown
			if !errors.As(err, &thrown) {
				errorText = "go-error:" + err.Error()
			} else if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
				errorText = "error:" + get(thrown.Value, "name").Primitive.Str
			} else {
				errorText = liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
			}
			break
		}
		if op == 167 {
			returned = state.Frame.Result
			observations = append(observations, regexpDescribe(t, returned))
		}
	}
	out := map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "consumed": consumed, "error": errorText}
	if op == 122 {
		out["result"] = regexpWire(returned)
		if liveDefined(returned) {
			out["regexp"] = map[string]any{"source": regexpWire(get(returned, "source")), "flags": regexpWire(get(returned, "flags")), "lastIndex": regexpWire(get(returned, "lastIndex"))}
		}
	} else {
		out["result"] = observations
	}
	if liveDefined(rx) {
		out["lastIndex"] = regexpWire(get(rx, "lastIndex"))
	}
	return out
}

func TestLiveRegExpMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/liveregexp-original.json")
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
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("unsupported original handler")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(fmt.Sprintf("%d/%s", handler.Opcode, mode), func(t *testing.T) {
				actual := executeRegExpFixture(t, handler.Opcode, mode, plan)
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
					t.Fatalf("Go %s\nNode %s", a, e)
				}
			})
		}
	}
	if count != 60 {
		t.Fatal("incomplete original RegExp fixture", count)
	}
}
