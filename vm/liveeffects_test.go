package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
)

type effectObservation struct {
	Opcode        int      `json:"opcode"`
	Mode          string   `json:"mode"`
	Events        []string `json:"events"`
	Outputs       []string `json:"outputs"`
	Error         string   `json:"error"`
	Consumed      int      `json:"consumed"`
	Provided      int      `json:"provided"`
	ChildPresent  bool     `json:"child_present"`
	ChildValue    string   `json:"child_value"`
	ParentPresent bool     `json:"parent_present"`
	ParentValue   string   `json:"parent_value"`
}

type effectTestObject struct {
	label, mode   string
	events        *[]string
	values        map[string]LiveValue
	proto         map[string]LiveValue
	parent        *effectTestObject
	array         bool
	length        int
	replacedArray *bool
}

func effectWire(v LiveValue) string {
	if v.Object != nil {
		o := v.Object.(*effectTestObject)
		if o.label == "target" {
			return "target"
		}
		if o.array {
			return "array:" + strconv.Itoa(o.length)
		}
		return "object"
	}
	switch p := v.Primitive; p.Kind {
	case KindString:
		return "string:" + p.Str
	case KindNumber:
		return "number:" + p.Source()
	case KindBoolean:
		return "boolean:" + p.Source()
	case KindNull:
		return "null"
	}
	return "undefined"
}
func effectKey(v LiveValue) string {
	if v.Object != nil {
		panic("fixture object key")
	}
	return toString(v.Primitive)
}
func (o *effectTestObject) event(s string) { *o.events = append(*o.events, s) }
func (o *effectTestObject) Get(key LiveValue) (LiveValue, error) {
	k := effectKey(key)
	o.event("get:" + o.label + ":" + k)
	if o.label == "target" && o.mode == "get-throw" {
		return LiveValue{}, &LiveThrown{LivePrimitive(String("getter-failure"))}
	}
	if o.label == "target" && o.mode == "getter-replaces-array" {
		*o.replacedArray = true
	}
	v, ok := o.values[k]
	if !ok {
		v = o.proto[k]
	}
	return v, nil
}
func (o *effectTestObject) Has(key LiveValue) (bool, error) {
	k := effectKey(key)
	o.event("has:" + o.label + ":" + k)
	_, ok := o.values[k]
	_, inherited := o.proto[k]
	return ok || inherited, nil
}
func (o *effectTestObject) Set(key, value LiveValue) error {
	k := effectKey(key)
	o.event("set:" + o.label + ":" + k + ":" + effectWire(value))
	if o.label == "target" && o.mode == "set-throw" {
		return &LiveThrown{LivePrimitive(String("setter-failure"))}
	}
	if o.label == "target" && o.mode == "setter-mutates-scope" {
		o.parent.values["5"] = LivePrimitive(Number(99))
	}
	o.values[k] = value
	return nil
}

func executeEffectFixture(op int, seq, mode string, plan LiveEffectPlan) effectObservation {
	r := effectObservation{Opcode: op, Mode: mode, Events: []string{}, Outputs: []string{}}
	makeObject := func(label string) *effectTestObject {
		return &effectTestObject{label: label, mode: mode, events: &r.Events, values: map[string]LiveValue{}}
	}
	parent, child, target := makeObject("parent"), makeObject("child"), makeObject("target")
	if mode != "missing" {
		parent.values["5"] = LivePrimitive(Number(11))
	}
	if mode == "shadow-undefined" {
		child.values["5"] = LivePrimitive(Undefined())
	}
	if mode == "inherited-undefined" {
		child.proto = map[string]LiveValue{"5": LivePrimitive(Undefined())}
	}
	target.values["x"] = LivePrimitive(Number(7))
	target.parent = parent
	replacedArray := false
	target.replacedArray = &replacedArray
	scope := &LiveScope{Slots: child, Parent: &LiveScope{Slots: parent}}
	args := []LiveValue{}
	for _, s := range seq {
		switch s {
		case 'G':
			args = append(args, LiveValue{Object: target}, LivePrimitive(String("x")))
		case 'P':
			args = append(args, LiveValue{Object: target}, LivePrimitive(String("x")), LivePrimitive(Number(23)))
		case 'L', 'D':
			args = append(args, LivePrimitive(Number(5)))
		case 'S', 'W':
			args = append(args, LivePrimitive(Number(5)), LivePrimitive(Number(31)))
		case 'A':
			args = append(args, LivePrimitive(Number(3)))
		case 'M':
			args = append(args, LivePrimitive(Number(31)))
		}
	}
	r.Provided = len(args)
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			r.Events = append(r.Events, "read")
			if kind != "value" {
				return LiveValue{}, fmt.Errorf("unexpected reader kind")
			}
			if r.Consumed >= len(args) {
				return LiveValue{}, fmt.Errorf("fixture-underflow")
			}
			v := args[r.Consumed]
			r.Consumed++
			if mode == "reader-replaces-array" && v.Object == nil && v.Primitive.Kind == KindNumber && v.Primitive.Num == 3 {
				replacedArray = true
			}
			return v, nil
		},
		Store: func(v LiveValue) error {
			w := effectWire(v)
			r.Events = append(r.Events, "store:"+w)
			r.Outputs = append(r.Outputs, w)
			return nil
		},
		Scope: func() (*LiveScope, error) { r.Events = append(r.Events, "scope"); return scope, nil },
		ResolveArray: func() (func(LiveValue) (LiveValue, error), error) {
			replacement := replacedArray
			return func(arg LiveValue) (LiveValue, error) {
				name, extra := "array", 0
				if replacement {
					name = "replacement-array"
					extra = 1
				}
				r.Events = append(r.Events, name)
				if mode == "array-throw" {
					return LiveValue{}, &LiveThrown{LivePrimitive(String("array-failure"))}
				}
				return LiveValue{Object: &effectTestObject{array: true, length: int(arg.Primitive.Num) + extra}}, nil
			}, nil
		},
		Literal: func(array bool) (LiveValue, error) { return LiveValue{Object: &effectTestObject{array: array}}, nil },
	}
	if err := plan.Execute(h); err != nil {
		r.Error = err.Error()
	}
	_, r.ChildPresent = child.values["5"]
	v, ok := child.values["5"]
	if !ok {
		v = child.proto["5"]
	}
	r.ChildValue = effectWire(v)
	_, r.ParentPresent = parent.values["5"]
	r.ParentValue = effectWire(parent.values["5"])
	return r
}

func TestLiveEffectsMatchOriginalNodeAndFrida(t *testing.T) {
	b, err := os.ReadFile("testdata/liveeffects-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode        int
			Source        string
			InputSequence string `json:"input_sequence"`
			Cases         []effectObservation
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 73 {
		t.Fatalf("incomplete fixture: %d handlers", len(fixture.Handlers))
	}
	cases := 0
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveEffects(h.Source)
		if !ok {
			t.Fatalf("unrecognized original handler %d", h.Opcode)
		}
		if len(h.Cases) != 10 {
			t.Fatalf("missing cases for %d", h.Opcode)
		}
		for _, want := range h.Cases {
			cases++
			t.Run(fmt.Sprintf("%03d/%s", h.Opcode, want.Mode), func(t *testing.T) {
				got := executeEffectFixture(h.Opcode, h.InputSequence, want.Mode, plan)
				if !reflect.DeepEqual(got, want) {
					a, _ := json.Marshal(got)
					b, _ := json.Marshal(want)
					t.Fatalf("Go: %s\nOriginal: %s", a, b)
				}
			})
		}
	}
	t.Logf("matched %d original Node/Frida cases across %d exact handler sources", cases, len(fixture.Handlers))
}

func TestLiveThreeScopeReadsAfterPropertyRead(t *testing.T) {
	const source = `function(n,e,a,v,i,o){a(n,e(n)[e(n)]);for(var i=0;i<3;i++){for(var o=e(n),r=!1,l=v(n);l;l=l.O)if(o in l.v){a(n,l.v[o]),r=!0;break}if(!r)throw 'ball'}}`
	plan, ok := CompileLiveEffects(source)
	if !ok {
		t.Fatal("property plus three scope reads has no source-bound plan")
	}
	got := executeEffectFixture(181, "GLLL", "normal", plan)
	if got.Error != "" || got.Consumed != 5 || len(got.Outputs) != 4 {
		t.Fatalf("compound effect execution = %+v", got)
	}
	if !reflect.DeepEqual(got.Outputs, []string{"number:7", "number:11", "number:11", "number:11"}) {
		t.Fatalf("compound outputs = %v", got.Outputs)
	}
}
