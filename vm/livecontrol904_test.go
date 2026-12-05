package vm

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"testing"
)

type control904Observation struct {
	Opcode        int      `json:"opcode"`
	Mode          string   `json:"mode"`
	Events        []string `json:"events"`
	Outputs       []string `json:"outputs"`
	Error         string   `json:"error"`
	Consumed      int      `json:"consumed"`
	Provided      int      `json:"provided"`
	TargetPresent bool     `json:"target_present"`
	TargetValue   string   `json:"target_value"`
	TargetKeys    []string `json:"target_keys"`
}

// control904Realm models the realm[3] object the original handler writes to.
// A refused write is silent because the decoded handler body is sloppy mode.
type control904Realm struct {
	mode   string
	events *[]string
	values map[string]LiveValue
	keys   []string
}

func (o *control904Realm) wire(v LiveValue) string {
	if v.Object == o {
		return "realm3"
	}
	if v.Object != nil {
		return "object"
	}
	switch v.Primitive.Kind {
	case KindString:
		return "string:" + v.Primitive.Str
	case KindNumber:
		return "number:" + v.Primitive.Source()
	case KindBoolean:
		return "boolean:" + v.Primitive.Source()
	case KindNull:
		return "null"
	}
	return "undefined"
}
func (o *control904Realm) Get(key LiveValue) (LiveValue, error) {
	k := toString(key.Primitive)
	*o.events = append(*o.events, "get:realm3:"+k)
	return o.values[k], nil
}
func (o *control904Realm) Has(key LiveValue) (bool, error) {
	k := toString(key.Primitive)
	*o.events = append(*o.events, "has:realm3:"+k)
	_, ok := o.values[k]
	return ok, nil
}
func (o *control904Realm) Set(key, value LiveValue) error {
	k := toString(key.Primitive)
	*o.events = append(*o.events, "set:realm3:"+k+":"+o.wire(value))
	if o.mode == "set-throw" {
		return &LiveThrown{LivePrimitive(String("setter-failure"))}
	}
	if o.mode == "set-refused" {
		return nil
	}
	if _, seen := o.values[k]; !seen {
		o.keys = append(o.keys, k)
	}
	o.values[k] = value
	return nil
}

func executeControl904Fixture(op int, mode string, plan LiveControlPlan) control904Observation {
	r := control904Observation{Opcode: op, Mode: mode, Events: []string{}, Outputs: []string{}, TargetKeys: []string{}}
	realm := &control904Realm{mode: mode, events: &r.Events, values: map[string]LiveValue{}}
	key := LivePrimitive(String("k"))
	if mode == "numeric-key" {
		key = LivePrimitive(Number(7))
	}
	value := LivePrimitive(Number(23))
	if mode == "undefined-value" {
		value = LivePrimitive(Undefined())
	}
	args := []LiveValue{key, value}
	r.Provided = len(args)
	scope := &LiveScope{Slots: &control904Realm{mode: mode, events: &r.Events, values: map[string]LiveValue{}}}
	state := &LiveControlState{Frame: &LiveControlFrame{PC: LivePrimitive(Number(17)), Scope: scope}}
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			r.Events = append(r.Events, "read")
			if r.Consumed >= len(args) {
				return LiveValue{}, &LiveThrown{LivePrimitive(String("fixture-underflow"))}
			}
			v := args[r.Consumed]
			r.Consumed++
			return v, nil
		},
		Store: func(v LiveValue) error {
			w := realm.wire(v)
			r.Events = append(r.Events, "store:"+w)
			r.Outputs = append(r.Outputs, w)
			return nil
		},
		Scope: func() (*LiveScope, error) { r.Events = append(r.Events, "scope"); return scope, nil },
	}
	if _, err := plan.Execute(state, h, [4]LiveValue{{}, {}, {}, {Object: realm}}); err != nil {
		r.Error = err.Error()
	}
	k := toString(key.Primitive)
	v, present := realm.values[k]
	r.TargetPresent = present
	r.TargetValue = realm.wire(v)
	r.TargetKeys = append(r.TargetKeys, realm.keys...)
	sort.Strings(r.TargetKeys)
	return r
}

// The original 904 slot 142 writes one property onto the realm[3] object and
// then stores that object. Node is the baseline; goja ran the same cases.
func TestLive904ControlRealmWriteMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livecontrol904-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Build             string           `json:"build"`
		Baseline          string           `json:"baseline"`
		Modes             []string         `json:"modes"`
		EngineDifferences []map[string]any `json:"engine_differences"`
		Handlers          []struct {
			Opcode int                     `json:"opcode"`
			Source string                  `json:"source"`
			Cases  []control904Observation `json:"cases"`
		} `json:"handlers"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Build != "j-1.2.904" || fixture.Baseline != "node" {
		t.Fatalf("unexpected fixture provenance %q/%q", fixture.Build, fixture.Baseline)
	}
	if len(fixture.Handlers) != 1 {
		t.Fatalf("expected 1 new 904 control handler, got %d", len(fixture.Handlers))
	}
	cases := 0
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveControl(h.Source)
		if !ok {
			t.Fatalf("904 control handler %d does not compile", h.Opcode)
		}
		if len(h.Cases) != len(fixture.Modes) {
			t.Fatalf("handler %d has %d cases, want %d", h.Opcode, len(h.Cases), len(fixture.Modes))
		}
		for _, want := range h.Cases {
			sort.Strings(want.TargetKeys)
			got := executeControl904Fixture(h.Opcode, want.Mode, plan)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("904 handler %d mode %q:\n go   %+v\n orig %+v", h.Opcode, want.Mode, got, want)
			}
			cases++
		}
	}
	if cases != len(fixture.Modes) {
		t.Fatalf("compared %d cases, want %d", cases, len(fixture.Modes))
	}
	if len(fixture.EngineDifferences) != 0 {
		t.Logf("retained %d Node/goja differences", len(fixture.EngineDifferences))
	}
}
