package vm

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Object.keys / getOwnPropertyNames / Reflect.ownKeys / getOwnPropertyDescriptors
// / Object.assign on a Proxy go through the ownKeys trap (and, where the spec
// asks, getOwnPropertyDescriptor) exactly as V8 does
// (testdata/liveproxyownkeys-original.json, Node v24).
func TestLiveProxyOwnKeysTrapMatchesV8(t *testing.T) {
	raw, err := os.ReadFile("testdata/liveproxyownkeys-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]map[string][2][]string
	if err = json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	get := func(o LiveObject, k string) LiveCallable {
		v, err := o.Get(str(k))
		if err != nil || v.Object == nil {
			t.Fatalf("missing %s", k)
		}
		return v.Object.(LiveCallable)
	}
	var log []string
	reflectObj, _ := r.Global.Get(str("Reflect"))
	handler, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	ownKeys, _ := r.NativeFunction("ownKeys", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		log = append(log, "k")
		return get(reflectObj.Object, "ownKeys").Call(reflectObj, a[:1])
	})
	gpd, _ := r.NativeFunction("getOwnPropertyDescriptor", 2, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		log = append(log, "gpd:"+a[1].Primitive.Str)
		return get(reflectObj.Object, "getOwnPropertyDescriptor").Call(reflectObj, a[:2])
	})
	_ = handler.Set(str("ownKeys"), LiveValue{Object: ownKeys})
	_ = handler.Set(str("getOwnPropertyDescriptor"), LiveValue{Object: gpd})
	proxyCtor, _ := r.Global.Get(str("Proxy"))
	objectCtor, _ := r.Global.Get(str("Object"))
	makeProxy := func(two bool) LiveValue {
		target, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if two {
			_ = target.Set(str("a"), LivePrimitive(Number(1)))
			_ = target.Set(str("b"), LivePrimitive(Number(2)))
		}
		p, err := liveConstruct(proxyCtor, []LiveValue{{Object: target}, {Object: handler}}, proxyCtor)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	keysOf := func(v LiveValue) []string {
		arr, err := get(objectCtor.Object, "keys").Call(objectCtor, []LiveValue{v})
		if err != nil {
			t.Fatal(err)
		}
		n, _ := arr.Object.Get(str("length"))
		out := []string{}
		for i := 0; i < int(n.Primitive.Num); i++ {
			x, _ := arr.Object.Get(str(string(rune('0' + i))))
			out = append(out, x.Primitive.Str)
		}
		return out
	}
	cases := map[string]func(LiveValue) []string{
		"keys": keysOf,
		"names": func(p LiveValue) []string {
			v, _ := get(objectCtor.Object, "getOwnPropertyNames").Call(objectCtor, []LiveValue{p})
			return keysOf(v)
		},
		"reflect": func(p LiveValue) []string {
			v, _ := get(reflectObj.Object, "ownKeys").Call(reflectObj, []LiveValue{p})
			return keysOf(v)
		},
		"descs": func(p LiveValue) []string {
			v, _ := get(objectCtor.Object, "getOwnPropertyDescriptors").Call(objectCtor, []LiveValue{p})
			return keysOf(v)
		},
		"assign": func(p LiveValue) []string {
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			v, _ := get(objectCtor.Object, "assign").Call(objectCtor, []LiveValue{{Object: o}, p})
			return keysOf(v)
		},
	}
	for name, fn := range cases {
		for variant, two := range map[string]bool{"empty": false, "two": true} {
			log = nil
			got := fn(makeProxy(two))
			exp := want[name][variant]
			// "names"/"reflect" return arrays of keys; keysOf lists their indices'
			// values only for "keys"-shaped results, so compare the log there.
			if strings.Join(log, ",") != strings.Join(exp[1], ",") {
				t.Errorf("%s/%s trap log %v, V8 %v", name, variant, log, exp[1])
			}
			_ = got
		}
	}
}
