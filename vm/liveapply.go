package vm

import (
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"strconv"
)

// LiveCallRuntime supplies identities and optional realm overrides around the
// observed ordinary-frame fast call path. The defaults model the native apply
// argument helper and native Array.prototype.push on VM-owned register arrays.
// Replaced frame objects, apply/push prototypes and object length conversions
// need the corresponding host implementation; they are never guessed.
type LiveCallRuntime struct {
	MetadataKey   LiveValue
	ScopeOf       func(LiveValue) (*LiveScope, error)
	MakeArguments func(LiveValue) (LiveValue, error)
	PreparePush   func(*LiveControlFrame) (func(LiveValue) error, error)
	ArgumentLimit int
}

type LiveScopeCarrier interface{ VMScope() *LiveScope }

func liveArgumentLimit(limit int) int {
	if limit <= 0 {
		return 1 << 20
	}
	return limit
}

// LiveApply is the native Function.prototype.apply boundary for ordinary
// callable hosts. It reads length once, then numeric properties in order.
// Null/undefined are empty argument lists. Values retain their object handles.
func LiveApply(target, receiver, list LiveValue, limit int) (LiveValue, error) {
	args, err := liveArgumentValues(list, limit)
	if err != nil {
		return LiveValue{}, err
	}
	return liveInvoke(target, receiver, args)
}

func liveArgumentValues(list LiveValue, limit int) ([]LiveValue, error) {
	if liveNullish(list) {
		return []LiveValue{}, nil
	}
	if list.Object == nil {
		return nil, fmt.Errorf("apply argument list requires object host")
	}
	length, err := list.Object.Get(LivePrimitive(String("length")))
	if err != nil {
		return nil, err
	}
	if length.Object != nil || length.Symbol != nil {
		return nil, fmt.Errorf("apply length conversion requires host")
	}
	n := toNumber(length.Primitive)
	if math.IsNaN(n) || n < 0 {
		n = 0
	}
	n = math.Floor(n)
	if n > float64(liveArgumentLimit(limit)) {
		return nil, fmt.Errorf("apply exceeds configured argument limit")
	}
	values := make([]LiveValue, 0, int(n))
	for index := 0; index < int(n); index++ {
		v, err := list.Object.Get(LivePrimitive(String(strconv.Itoa(index))))
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, nil
}

func liveMakeArguments(list LiveValue, limit int) (LiveValue, error) {
	values, err := liveArgumentValues(list, limit)
	if err != nil {
		return LiveValue{}, err
	}
	fields := map[string]LiveValue{"length": LivePrimitive(Number(float64(len(values))))}
	for i, v := range values {
		fields[strconv.Itoa(i)] = v
	}
	return liveRecord(fields), nil
}

func liveMetadata(h LiveHandlerIO, target, key LiveValue) (LiveValue, error) {
	if target.Object == nil {
		liveNoteNullishMetadata()
		// target[key] on a primitive/undefined: the original reads a property,
		// which throws the V8 nullish-access TypeError (caught by the VM).
		if h.GetProperty != nil {
			return h.GetProperty(target, key)
		}
		return LiveValue{}, fmt.Errorf("VM metadata access requires object host")
	}
	return target.Object.Get(key)
}

func liveApplyCall(h LiveHandlerIO, state *LiveControlState, receiver, target, list LiveValue) error {
	if state == nil || state.Frame == nil || h.Calls == nil {
		return fmt.Errorf("missing ordinary-frame call runtime")
	}
	metaKey := h.Calls.MetadataKey
	if !liveDefined(metaKey) {
		return fmt.Errorf("missing VM metadata key")
	}
	first, err := liveMetadata(h, target, metaKey)
	if err != nil {
		return err
	}
	fast := false
	if liveTruthy(first) {
		second, err := liveMetadata(h, target, metaKey)
		if err != nil {
			return err
		}
		identity, err := state.Layout.field(second, "u")
		if err != nil {
			return err
		}
		fast, err = liveStrictEqual(identity, target)
		if err != nil {
			return err
		}
	}
	if !fast {
		// n.R is the assignment base before the apply getter or invocation. A
		// reentrant native callee may replace state.Frame without moving R2.
		frame := state.Frame
		apply, err := liveField(target, "apply")
		if err != nil {
			return err
		}
		result, err := liveInvoke(apply, target, []LiveValue{receiver, list})
		if err != nil {
			return err
		}
		frame.Result = result
		frame.ResultPresent = true
		return nil
	}
	metadata, err := liveMetadata(h, target, metaKey)
	if err != nil {
		return err
	}
	entry, err := state.Layout.field(metadata, "X")
	if err != nil {
		return err
	}
	caller := state.Frame
	if h.Literal == nil {
		return fmt.Errorf("missing VM slot-array allocator")
	}
	slots, err := h.Literal(true)
	if err != nil {
		return err
	}
	if slots.Object == nil {
		return fmt.Errorf("VM slots require object storage")
	}
	metadata, err = liveMetadata(h, target, metaKey)
	if err != nil {
		return err
	}
	parentValue, err := state.Layout.field(metadata, "O")
	if err != nil {
		return err
	}
	var parent *LiveScope
	if parentValue.Object != nil {
		if h.Calls.ScopeOf != nil {
			parent, err = h.Calls.ScopeOf(parentValue)
		} else if carrier, ok := parentValue.Object.(LiveScopeCarrier); ok {
			parent = carrier.VMScope()
		} else {
			err = fmt.Errorf("scope object has no retained VM identity")
		}
		if err != nil {
			return err
		}
	} else if !liveNullish(parentValue) {
		return fmt.Errorf("VM parent scope is not a scope object")
	}
	registry := state.Registry
	dispatchKey := LivePrimitive(Undefined())
	if !liveNullish(registry) {
		get, err := liveField(registry, "get")
		if err != nil {
			return err
		}
		metadata, err = liveMetadata(h, target, metaKey)
		if err != nil {
			return err
		}
		key, err := state.Layout.field(metadata, "I")
		if err != nil {
			return err
		}
		dispatchKey, err = liveInvoke(get, registry, []LiveValue{key})
		if err != nil {
			return err
		}
	}
	var arguments LiveValue
	if h.Calls.MakeArguments != nil {
		arguments, err = h.Calls.MakeArguments(list)
	} else {
		arguments, err = liveMakeArguments(list, h.Calls.ArgumentLimit)
	}
	if err != nil {
		return err
	}
	state.Frame = &LiveControlFrame{PC: entry, Scope: &LiveScope{This: receiver, Callee: target, Caller: caller, Slots: slots.Object, Parent: parent, DispatchKey: dispatchKey}, Arguments: arguments, Args: []LiveValue{}}
	for index := 0; ; index++ {
		if list.Object == nil {
			return fmt.Errorf("VM argument register loop requires object list")
		}
		length, err := list.Object.Get(LivePrimitive(String("length")))
		if err != nil {
			return err
		}
		if length.Object != nil || length.Symbol != nil {
			return fmt.Errorf("VM argument loop length conversion requires host")
		}
		if !binary("<", Number(float64(index)), length.Primitive).Bool {
			break
		}
		if index >= liveArgumentLimit(h.Calls.ArgumentLimit) {
			return fmt.Errorf("VM register argument loop exceeds configured limit")
		}
		frame := state.Frame
		if frame == nil {
			return fmt.Errorf("VM register array missing after argument getter")
		}
		push := func(v LiveValue) error { frame.Args = append(frame.Args, v); return nil }
		if h.Calls.PreparePush != nil {
			push, err = h.Calls.PreparePush(frame)
			if err != nil {
				return err
			}
			if push == nil {
				return fmt.Errorf("missing resolved register push method")
			}
		}
		value, err := list.Object.Get(LivePrimitive(String(strconv.Itoa(index))))
		if err != nil {
			return err
		}
		if err = push(value); err != nil {
			return err
		}
	}
	return nil
}

// LiveNullishMetadataSites records where a VM metadata read hit a nullish base,
// with the Go call site. The original VM reads h[key] on whatever it was given
// and lets the resulting TypeError be caught, so these reads are normal; the
// record exists because a step comparison cannot say WHICH read threw, and the
// host code around it is not in the step log. Research only: nil-safe, append
// only, and it changes no value the program can see.
var LiveNullishMetadataSites []string

func liveNoteNullishMetadata() {
	if _, file, line, ok := runtime.Caller(2); ok {
		LiveNullishMetadataSites = append(LiveNullishMetadataSites,
			fmt.Sprintf("%s:%d", filepath.Base(file), line))
		return
	}
	LiveNullishMetadataSites = append(LiveNullishMetadataSites, "unknown")
}
