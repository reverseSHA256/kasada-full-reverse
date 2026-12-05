package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

func controlWire(v LiveValue, self LiveObject, layouts ...*LiveVMLayout) any {
	var layout *LiveVMLayout
	if len(layouts) > 0 {
		layout = layouts[0]
	}
	if v.Object != nil {
		if v.Object == self {
			return "state"
		}
		r := v.Object.(*liveControlRecord)
		out := map[string]any{}
		for _, k := range []string{"$", "a", "o", "i"} {
			k = layout.OriginalKey(k)
			if v, ok := r.lookup(k); ok {
				out[k] = controlWire(v, self, layout)
			}
		}
		return out
	}
	p := v.Primitive
	switch p.Kind {
	case KindUndefined:
		return "undefined"
	case KindNull:
		return "null"
	case KindString:
		return "string:" + p.Str
	case KindNumber:
		return "number:" + p.Source()
	case KindBoolean:
		return "boolean:" + p.Source()
	}
	panic("fixture kind")
}

func executeControlFixture(op int, scenario string, plan LiveControlPlan, layouts ...*LiveVMLayout) map[string]any {
	var layout *LiveVMLayout
	if len(layouts) > 0 {
		layout = layouts[0]
	}
	wire := func(v LiveValue, self LiveObject) any { return controlWire(v, self, layout) }
	prim := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	record := func(v LiveValue) LiveValue { return layout.record(map[string]LiveValue{"$": v}) }
	trampoline := &LiveControlFrame{PC: prim(0)}
	parent := &LiveScope{Slots: liveRecord(map[string]LiveValue{}).Object, Caller: trampoline, This: str("parent-this"), Callee: str("parent-callee")}
	caller := &LiveControlFrame{PC: prim(19), Scope: parent, Result: str("old-result")}
	scope := &LiveScope{Slots: liveRecord(map[string]LiveValue{}).Object, Parent: parent, Caller: caller, This: str("child-this"), Callee: str("child-callee")}
	regs := &LiveControlFrame{PC: prim(17), Scope: scope, Result: str("child-result")}
	state := &LiveControlState{Layout: layout, Frame: regs, Self: liveRecord(map[string]LiveValue{})}
	args := []LiveValue{}
	switch op {
	case 39, 66:
		args = []LiveValue{prim(23)}
	case 14, 187:
		args = []LiveValue{prim(77)}
	case 35, 74, 86, 104, 165:
		args = []LiveValue{prim(5)}
	case 140:
		args = []LiveValue{prim(91)}
	case 113, 115:
		c := 1.
		if scenario == "falsy" {
			c = 0
		}
		args = []LiveValue{prim(c), prim(91)}
	}
	setSlot := func(value LiveValue) {
		if err := scope.Slots.Set(prim(5), value); err != nil {
			panic(err)
		}
	}
	switch scenario {
	case "finally":
		scope.Finally = prim(77)
	case "zero-finally":
		scope.Finally = prim(0)
	case "parent-catch":
		parent.Catch = prim(88)
	case "finally-only":
		scope.Finally = prim(77)
		parent.Catch = prim(88)
	case "local-catch":
		scope.Catch = prim(66)
	case "pending":
		state.Pending = record(prim(41))
	case "null-pending":
		state.Pending = LivePrimitive(Null())
	case "parked-return":
		scope.ParkedReturn = record(prim(29))
	case "parked-jump":
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(2)
		scope.Finally = prim(77)
	case "last-jump":
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(1)
		scope.Finally = prim(77)
	case "saved-throw":
		setSlot(record(prim(37)))
		parent.Catch = prim(88)
	case "restore", "restore-pending", "restore-return", "restore-jump":
		setSlot(layout.record(map[string]LiveValue{"a": record(prim(29)), "o": prim(92), "i": prim(2)}))
		switch scenario {
		case "restore-pending":
			state.Pending = record(prim(41))
		case "restore-return":
			scope.ParkedReturn = record(prim(31))
		case "restore-jump":
			scope.JumpTarget = prim(71)
		}
	case "save":
		scope.ParkedReturn = record(prim(29))
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(2)
	case "pending-and-jump":
		state.Pending = record(prim(41))
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(2)
		scope.Finally = prim(77)
		parent.Catch = prim(88)
	case "return-and-jump":
		scope.ParkedReturn = record(prim(29))
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(1)
		scope.Finally = prim(77)
	case "return-and-saved-throw":
		scope.ParkedReturn = record(prim(29))
		setSlot(record(prim(37)))
		parent.Catch = prim(88)
	case "pending-and-local-catch":
		state.Pending = record(prim(41))
		scope.Catch = prim(66)
		scope.JumpTarget = prim(92)
		scope.JumpCount = prim(2)
	}
	events := []string{}
	outputs := []any{}
	pos := 0
	h := LiveHandlerIO{Read: func(kind string) (LiveValue, error) {
		events = append(events, "read")
		if pos >= len(args) {
			return LiveValue{}, fmt.Errorf("fixture-underflow")
		}
		v := args[pos]
		pos++
		return v, nil
	}, Store: func(v LiveValue) error {
		events = append(events, "store")
		outputs = append(outputs, wire(v, state.Self.Object))
		return nil
	}, Scope: func() (*LiveScope, error) { events = append(events, "scope"); return state.Frame.Scope, nil }}
	env := [4]LiveValue{str("global"), liveRecord(map[string]LiveValue{"0": str("promise"), "1": str("regenerator")}), str("program"), str("dispatch")}
	halt, err := plan.Execute(state, h, env)
	var thrown any = ""
	if err != nil {
		if e, ok := err.(*LiveThrown); ok {
			thrown = wire(e.Value, state.Self.Object)
		} else {
			thrown = "Go error: " + err.Error()
		}
	}
	result := any("undefined")
	if halt {
		result = "null"
	}
	snap := func(s *LiveScope) any {
		v, e := s.Slots.Get(prim(5))
		if e != nil {
			panic(e)
		}
		present, e := s.Slots.Has(prim(5))
		if e != nil {
			panic(e)
		}
		return map[string]any{layout.OriginalKey("g"): wire(s.ParkedReturn, state.Self.Object), layout.OriginalKey("j"): wire(s.JumpTarget, state.Self.Object), layout.OriginalKey("p"): wire(s.JumpCount, state.Self.Object), layout.OriginalKey("y"): wire(s.Finally, state.Self.Object), layout.OriginalKey("S"): wire(s.Catch, state.Self.Object), "slot_present": present, "slot": wire(v, state.Self.Object)}
	}
	active := "trampoline"
	if state.Frame == regs {
		active = "child"
	} else if state.Frame == caller {
		active = "caller"
	}
	return map[string]any{"opcode": float64(op), "scenario": scenario, "events": events, "outputs": outputs, "consumed": float64(pos), "error": thrown, "result": result, "active": active, "pc": wire(state.Frame.PC, state.Self.Object), "r2": wire(state.Frame.Result, state.Self.Object), "pending": wire(state.Pending, state.Self.Object), "child": snap(scope), "parent": snap(parent)}
}

func TestLiveControlMatchesOriginalRuntimes(t *testing.T) {
	b, err := os.ReadFile("testdata/livecontrol-original.json")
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
	if len(fixture.Handlers) != 22 {
		t.Fatalf("incomplete control fixture")
	}
	count := 0
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveControl(h.Source)
		if !ok {
			t.Fatalf("missing original control %d", h.Opcode)
		}
		for _, want := range h.Cases {
			count++
			scenario := want["scenario"].(string)
			t.Run(fmt.Sprintf("%03d/%s", h.Opcode, scenario), func(t *testing.T) {
				got := executeControlFixture(h.Opcode, scenario, plan)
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
	t.Logf("matched %d original Node/goja/Frida cases across %d handler sources", count, len(fixture.Handlers))
}

// liveRecordLength reads "length" the way the program does, through Get, so a
// lazily backed arguments record answers the same as a filled map.
func liveRecordLength(r *liveControlRecord) float64 {
	v, _ := r.Get(LivePrimitive(String("length")))
	return v.Primitive.Num
}
