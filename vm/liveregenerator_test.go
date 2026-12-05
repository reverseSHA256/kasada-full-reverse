package vm

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

type regenKey struct {
	K   string `json:"k"`
	Acc bool   `json:"acc"`
	T   string `json:"t"`
	W   bool   `json:"w"`
	E   bool   `json:"e"`
	C   bool   `json:"c"`
}

// Fixture: Node report; goja and Frida QJS reports are identical
// (evidence/2026-10-17/regenerator/original/).
func TestLiveRegeneratorMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveregenerator-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		WKeys          []regenKey `json:"W_keys"`
		MKeys          []regenKey `json:"m_keys"`
		EKeys          []regenKey `json:"E_keys"`
		GKeys          []regenKey `json:"g_keys"`
		FPrototypeKeys []regenKey `json:"f_prototype_keys"`
		FPrototypeDesc []regenKey `json:"f_prototype_desc"`
		MarkNonobject  string     `json:"mark_nonobject"`
		MarkFrozen     string     `json:"mark_frozen"`
	}
	if err = json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	rg, err := InstallLiveRegenerator(r)
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	keys := func(o LiveObject) []regenKey {
		ko, ok := o.(interface{ OrdinaryOwnKeys() ([]LiveValue, error) })
		if !ok {
			t.Fatalf("no own keys on %T", o)
		}
		ks, err := ko.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		out := []regenKey{}
		for _, k := range ks {
			d, _, err := o.(interface {
				OwnProperty(LiveValue) (LiveProperty, bool, error)
			}).OwnProperty(k)
			if err != nil {
				t.Fatal(err)
			}
			name := k.Primitive.Str
			if k.Symbol != nil {
				name = "@" + k.Symbol.Description()
			}
			typ := "undefined"
			switch {
			case d.Accessor:
			case d.Value.Object != nil && liveIsCallable(d.Value):
				typ = "function"
			case d.Value.Object != nil:
				typ = "object"
			case d.Value.Symbol != nil:
				typ = "symbol"
			case d.Value.Primitive.Kind == KindString:
				typ = "string"
			case d.Value.Primitive.Kind == KindNumber:
				typ = "number"
			case d.Value.Primitive.Kind == KindBoolean:
				typ = "boolean"
			}
			out = append(out, regenKey{name, d.Accessor, typ, d.Writable, d.Enumerable, d.Configurable})
		}
		return out
	}
	check := func(name string, got, want []regenKey) {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s keys\n got %+v\nwant %+v", name, got, want)
		}
	}
	check("W", keys(rg.Exports), want.WKeys)
	check("m", keys(rg.GeneratorFunctionPrototype), want.MKeys)
	check("E", keys(rg.GeneratorPrototype), want.EKeys)
	check("g", keys(rg.GeneratorFunction), want.GKeys)
	if proto, _ := rg.GeneratorPrototype.GetPrototypeOf(); proto.Object != LiveObject(r.IteratorPrototype) {
		t.Error("E must inherit %IteratorPrototype%")
	}
	mark, _ := rg.Exports.Get(str("mark"))
	f, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "f", Constructor: true}, func(LiveValue, []LiveValue) (LiveValue, error) { return LiveValue{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	ret, err := mark.Object.(LiveCallable).Call(LivePrimitive(Undefined()), []LiveValue{{Object: f}})
	if err != nil || ret.Object != LiveObject(f) {
		t.Fatalf("mark return %v %v", ret, err)
	}
	if again, err := mark.Object.(LiveCallable).Call(LivePrimitive(Undefined()), []LiveValue{{Object: f}}); err != nil || again.Object != LiveObject(f) {
		t.Fatal("mark twice")
	}
	if p, _ := f.GetPrototypeOf(); p.Object != LiveObject(rg.GeneratorFunctionPrototype) {
		t.Fatal("marked function must inherit m")
	}
	fp, _ := f.Get(str("prototype"))
	check("f.prototype", keys(fp.Object), want.FPrototypeKeys)
	if p, _ := fp.Object.(*LiveOrdinaryObject).GetPrototypeOf(); p.Object != LiveObject(rg.GeneratorPrototype) {
		t.Fatal("f.prototype must inherit E")
	}
	all := keys(f)
	for _, k := range all {
		if k.K == "prototype" {
			check("f prototype desc", []regenKey{k}, want.FPrototypeDesc)
		}
	}
	isGen, _ := rg.Exports.Get(str("isGeneratorFunction"))
	if v, err := isGen.Object.(LiveCallable).Call(LivePrimitive(Undefined()), []LiveValue{{Object: f}}); err != nil || !v.Primitive.Bool {
		t.Fatalf("isGeneratorFunction %v %v", v, err)
	}
	errName := func(err error) string {
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			t.Fatalf("expected JS throw, got %v", err)
		}
		n, _ := thrown.Value.Object.Get(str("name"))
		return n.Primitive.Str
	}
	_, err = mark.Object.(LiveCallable).Call(LivePrimitive(Undefined()), []LiveValue{LivePrimitive(Number(5))})
	if got := errName(err); got != want.MarkNonobject {
		t.Errorf("mark(5) %s want %s", got, want.MarkNonobject)
	}
	z, _ := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "z", Constructor: true}, func(LiveValue, []LiveValue) (LiveValue, error) { return LiveValue{}, nil })
	freeze, _ := r.Object.Get(str("freeze"))
	if _, err = liveInvoke(freeze, LiveValue{Object: r.Object}, []LiveValue{{Object: z}}); err != nil {
		t.Fatal(err)
	}
	_, err = mark.Object.(LiveCallable).Call(LivePrimitive(Undefined()), []LiveValue{{Object: z}})
	if got := errName(err); got != want.MarkFrozen {
		t.Errorf("mark(frozen) %s want %s", got, want.MarkFrozen)
	}
}
