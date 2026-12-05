package vm

import (
	"errors"
	"testing"
)

// Expectations observed in Node v24.21.0:
// evidence/2026-10-17/performance/host-original/node-performance-{shape,setter}.json.
func TestLivePerformanceMatchesObservedNodeShape(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	p, err := InstallLivePerformance(r, func() (float64, error) { return 12.5, nil })
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	global, ok, err := r.Global.OwnProperty(key("performance"))
	if err != nil || !ok || !global.Accessor || !global.Enumerable || !global.Configurable {
		t.Fatalf("global descriptor %+v %v %v", global, ok, err)
	}
	read, err := r.Global.Get(key("performance"))
	if err != nil || read.Object != LiveObject(p.Instance) {
		t.Fatalf("read %+v %v", read, err)
	}
	if _, own, _ := p.Instance.OwnProperty(key("now")); own {
		t.Fatal("now must be inherited, not own")
	}
	d, ok, err := p.Prototype.OwnProperty(key("now"))
	if err != nil || !ok || d.Accessor || !d.Writable || !d.Enumerable || !d.Configurable {
		t.Fatalf("now descriptor %+v", d)
	}
	length, _ := p.Now.Get(key("length"))
	name, _ := p.Now.Get(key("name"))
	if length.Primitive.Num != 0 || name.Primitive.Str != "now" {
		t.Fatalf("now length/name %v %v", length, name)
	}
	v, err := p.Now.Call(read, nil)
	if err != nil || v.Primitive.Num != 12.5 {
		t.Fatalf("branded call %v %v", v, err)
	}
	var thrown *LiveThrown
	if _, err = p.Now.Call(LivePrimitive(Undefined()), nil); !errors.As(err, &thrown) {
		t.Fatalf("unbound call must throw a JS TypeError, got %v", err)
	}
	bind, _ := r.FunctionPrototype.Get(key("bind"))
	bound, err := bind.Object.(LiveCallable).Call(LiveValue{Object: p.Now}, []LiveValue{read})
	if err != nil {
		t.Fatal(err)
	}
	boundName, _ := bound.Object.Get(key("name"))
	if boundName.Primitive.Str != "bound now" {
		t.Fatalf("bound name %q", boundName.Primitive.Str)
	}
	if err = r.Global.Set(key("performance"), LivePrimitive(Number(5))); err != nil {
		t.Fatal(err)
	}
	after, _, _ := r.Global.OwnProperty(key("performance"))
	read, _ = r.Global.Get(key("performance"))
	if !after.Accessor || read.Primitive.Num != 5 {
		t.Fatalf("setter must keep accessor and replace value: %+v %v", after, read)
	}
}

func TestLivePerformanceWithoutClockIsExplicitBoundary(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	p, err := InstallLivePerformance(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	var thrown *LiveThrown
	if _, err = p.Now.Call(LiveValue{Object: p.Instance}, nil); err == nil || errors.As(err, &thrown) {
		t.Fatalf("missing clock must be a Go boundary error, got %v", err)
	}
}
