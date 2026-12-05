package main

// Chrome keeps WebIDL members on interface prototypes; instances such as
// crypto and performance have no own names. The live program walks each
// chain and joins every level's names into /tl rows, so both the level and the
// order are observable. Orders below are read from the decrypted real Chrome
// 155 body (evidence/2026-10-25/chrome-decrypt rows 8 and 207, §11.71).
// Members the fixture already implements are moved, keeping their behaviour;
// members it lacks are present with inert values (methods return undefined),
// which is recorded as presence-only rather than measured behaviour.

import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveIfaceMember struct {
	name      string
	attribute bool         // accessor on the prototype (vs method)
	fallback  vm.LiveValue // value when the fixture has none (attributes)
}

var (
	liveCryptoProto = []liveIfaceMember{{name: "getRandomValues"}, {name: "constructor"},
		{name: "subtle", attribute: true}, {name: "randomUUID"},
		{name: "seedRandomValue"}, {name: "setRandomBits"}}
	livePerformanceProto = []liveIfaceMember{{name: "timeOrigin", attribute: true},
		{name: "onresourcetimingbufferfull", attribute: true, fallback: vm.LivePrimitive(vm.Null())},
		{name: "clearMarks"}, {name: "clearMeasures"}, {name: "clearResourceTimings"},
		{name: "getEntries"}, {name: "getEntriesByName"}, {name: "getEntriesByType"},
		{name: "mark"}, {name: "measure"}, {name: "setResourceTimingBufferSize"},
		{name: "toJSON"}, {name: "now"}, {name: "constructor"},
		{name: "timing", attribute: true}, {name: "navigation", attribute: true},
		{name: "memory", attribute: true}, {name: "eventCounts", attribute: true},
		{name: "interactionCount", attribute: true, fallback: vm.LivePrimitive(vm.Number(0))}}
	liveEventTargetProto = []liveIfaceMember{{name: "addEventListener"},
		{name: "dispatchEvent"}, {name: "removeEventListener"}, {name: "when"}}
)

func liveReshapeOntoPrototype(r *vm.LiveCoreRealm, global, constructor string, levels ...[]liveIfaceMember) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	value, err := r.Global.Get(str(global))
	if err != nil {
		return err
	}
	instance, ok := value.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		return nil
	}
	ctor, _ := r.Global.Get(str(constructor))
	keys, err := instance.OrdinaryOwnKeys()
	if err != nil {
		return err
	}
	own := map[string]vm.LiveProperty{}
	// Members already inherited (performance.now lives on the existing
	// Performance.prototype) are taken from the chain, nearest first; dropping
	// them left `now` as an inert stub and every duration NaN (§11.71).
	for chain, _ := instance.GetPrototypeOf(); chain.Object != nil && chain.Object != vm.LiveObject(r.ObjectPrototype); {
		level, ok := chain.Object.(*vm.LiveOrdinaryObject)
		if !ok {
			break
		}
		levelKeys, err := level.OrdinaryOwnKeys()
		if err != nil {
			return err
		}
		for _, key := range levelKeys {
			if key.Object != nil || key.Symbol != nil || key.Primitive.Str == "constructor" {
				continue
			}
			if _, seen := own[key.Primitive.Str]; seen {
				continue
			}
			if property, has, err := level.OwnProperty(key); err == nil && has {
				own[key.Primitive.Str] = property
			}
		}
		chain, _ = level.GetPrototypeOf()
	}
	for _, key := range keys {
		if key.Object != nil || key.Symbol != nil {
			continue
		}
		property, has, err := instance.OwnProperty(key)
		if err != nil || !has {
			continue
		}
		own[key.Primitive.Str] = property
		if _, err = instance.Delete(key); err != nil {
			return err
		}
	}
	// Build from the outermost level (just above Object.prototype) inwards.
	parent := vm.LiveValue{Object: r.ObjectPrototype}
	for i := len(levels) - 1; i >= 0; i-- {
		proto, err := vm.NewLiveOrdinaryObject(parent, r.Coercion)
		if err != nil {
			return err
		}
		for _, m := range levels[i] {
			property, have := own[m.name]
			delete(own, m.name)
			switch {
			case m.name == "constructor":
				if ctor.Object == nil {
					continue
				}
				property = vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}
			case m.attribute:
				v := m.fallback
				if have {
					if property.Accessor {
						property.Enumerable, property.Configurable = true, true
						break
					}
					v = property.Value
				} else if v.Object == nil && v.Symbol == nil && v.Primitive.Kind == vm.KindUndefined {
					o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
					if err != nil {
						return err
					}
					v = vm.LiveValue{Object: o}
				}
				held := v
				getter, err := r.NativeFunction("get "+m.name, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return held, nil })
				if err != nil {
					return err
				}
				property = vm.LiveProperty{Accessor: true, Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}
			default:
				if !have {
					f, err := r.NativeFunction(m.name, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
						return vm.LivePrimitive(vm.Undefined()), nil
					})
					if err != nil {
						return err
					}
					property = vm.LiveProperty{Value: vm.LiveValue{Object: f}}
				}
				property.Writable, property.Enumerable, property.Configurable = true, true, true
			}
			if _, err = proto.DefineOwnProperty(str(m.name), property); err != nil {
				return err
			}
		}
		parent = vm.LiveValue{Object: proto}
	}
	// Anything the table does not name stays reachable on the innermost level.
	inner := parent.Object.(*vm.LiveOrdinaryObject)
	for _, key := range keys {
		if key.Object != nil || key.Symbol != nil {
			continue
		}
		if property, ok := own[key.Primitive.Str]; ok {
			if _, err = inner.DefineOwnProperty(key, property); err != nil {
				return err
			}
		}
	}
	if _, err = instance.SetPrototypeOf(parent); err != nil {
		return err
	}
	if ctor.Object != nil {
		if owner, ok := ctor.Object.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		}); ok {
			_, _ = owner.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: parent})
		}
	}
	return nil
}

func installLiveInterfacePrototypes(r *vm.LiveCoreRealm) error {
	if err := liveFillPerformanceMembers(r); err != nil {
		return err
	}
	if err := liveFillCryptoRandomUUID(r); err != nil {
		return err
	}
	if err := liveBisect("iproto-crypto", func() error {
		return liveReshapeOntoPrototype(r, "crypto", "Crypto", liveCryptoProto)
	}); err != nil {
		return err
	}
	return liveBisect("iproto-perf", func() error {
		return liveReshapeOntoPrototype(r, "performance", "Performance", livePerformanceProto, liveEventTargetProto)
	})
}

// liveFillPerformanceMembers gives performance the members Chrome has with
// Chrome's value TYPES before the reshape moves them. Presence-only stubs
// (timeOrigin {} instead of a number, getEntries() undefined instead of [])
// turned the /tl verdict from no x-kpsdk-r into 1-AQ on live sso runs
// (2026-10-25 bisect, §11.71). Values: timeOrigin is the epoch ms of the
// realm clock at install; entry lists are empty arrays (no resource/mark
// entries recorded); navigation is a reload-free navigate (type 0,
// redirectCount 0); memory carries Chrome's three heap counters; timing
// counts are 0 where no navigation timing is modelled.
func liveFillPerformanceMembers(r *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(f float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(f)) }
	value, err := r.Global.Get(str("performance"))
	if err != nil {
		return err
	}
	perf, ok := value.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		return nil
	}
	object := func(pairs ...any) (vm.LiveValue, error) {
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		for i := 0; i+1 < len(pairs); i += 2 {
			v := pairs[i+1]
			var lv vm.LiveValue
			switch x := v.(type) {
			case float64:
				lv = num(x)
			case vm.LiveValue:
				lv = x
			}
			if err = o.Set(str(pairs[i].(string)), lv); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: o}, nil
	}
	emptyArray := func() (vm.LiveValue, error) {
		a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		return vm.LiveValue{Object: a}, err
	}
	set := func(name string, v vm.LiveValue) error {
		if _, present, _ := perf.OwnProperty(str(name)); present {
			return nil
		}
		return perf.Set(str(name), v)
	}
	origin := 0.0
	if r.Now != nil {
		origin = r.Now()
	}
	if err = set("timeOrigin", num(origin)); err != nil {
		return err
	}
	if err = set("onresourcetimingbufferfull", vm.LivePrimitive(vm.Null())); err != nil {
		return err
	}
	// User Timing on performance.now()'s own clock: mark records startTime,
	// measure spans two marks (or navigation start / now), and the entry
	// getters return what was recorded. Collectors time themselves this way;
	// inert stubs made their durations null (rows 145/228/339, §11.71).
	nowFn, err := perf.Get(str("now"))
	if err != nil {
		return err
	}
	now := func() float64 {
		if nowFn.Object == nil {
			return 0
		}
		v, err := nowFn.Object.(vm.LiveCallable).Call(value, nil)
		if err != nil || v.Object != nil {
			return 0
		}
		return v.Primitive.Num
	}
	type entry struct {
		name, kind      string
		start, duration float64
		object          vm.LiveValue
	}
	entries := []*entry{}
	makeEntry := func(name, kind string, start, duration float64) (*entry, error) {
		o, err := object("name", str(name), "entryType", str(kind), "startTime", start, "duration", duration, "detail", vm.LivePrimitive(vm.Null()))
		if err != nil {
			return nil, err
		}
		e := &entry{name, kind, start, duration, o}
		entries = append(entries, e)
		return e, nil
	}
	list := func(keep func(*entry) bool) (vm.LiveValue, error) {
		a, err := emptyArray()
		if err != nil {
			return a, err
		}
		i := 0
		for _, e := range entries {
			if keep(e) {
				if err = a.Object.Set(str(fmt.Sprint(i)), e.object); err != nil {
					return a, err
				}
				i++
			}
		}
		return a, nil
	}
	argString := func(a []vm.LiveValue, i int) (string, bool) {
		if i >= len(a) || (a[i].Object == nil && a[i].Symbol == nil && a[i].Primitive.Kind == vm.KindUndefined) {
			return "", false
		}
		s, err := r.Coercion.ToString(a[i])
		return s, err == nil
	}
	markTime := func(name string) (float64, bool) {
		for i := len(entries) - 1; i >= 0; i-- {
			if entries[i].kind == "mark" && entries[i].name == name {
				return entries[i].start, true
			}
		}
		return 0, false
	}
	methods := []struct {
		name   string
		length float64
		body   func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
	}{
		{"getEntries", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return list(func(*entry) bool { return true })
		}},
		{"getEntriesByName", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, _ := argString(a, 0)
			kind, hasKind := argString(a, 1)
			return list(func(e *entry) bool { return e.name == name && (!hasKind || e.kind == kind) })
		}},
		{"mark", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, _ := argString(a, 0)
			e, err := makeEntry(name, "mark", now(), 0)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return e.object, nil
		}},
		{"measure", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, _ := argString(a, 0)
			start, end := 0.0, now()
			if s, ok := argString(a, 1); ok {
				t, found := markTime(s)
				if !found {
					return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'measure' on 'Performance': The mark '" + s + "' does not exist.")
				}
				start = t
			}
			if s, ok := argString(a, 2); ok {
				t, found := markTime(s)
				if !found {
					return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'measure' on 'Performance': The mark '" + s + "' does not exist.")
				}
				end = t
			}
			e, err := makeEntry(name, "measure", start, end-start)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return e.object, nil
		}},
		{"clearMarks", 0, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, has := argString(a, 0)
			kept := entries[:0]
			for _, e := range entries {
				if !(e.kind == "mark" && (!has || e.name == name)) {
					kept = append(kept, e)
				}
			}
			entries = kept
			return vm.LivePrimitive(vm.Undefined()), nil
		}},
		{"clearMeasures", 0, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, has := argString(a, 0)
			kept := entries[:0]
			for _, e := range entries {
				if !(e.kind == "measure" && (!has || e.name == name)) {
					kept = append(kept, e)
				}
			}
			entries = kept
			return vm.LivePrimitive(vm.Undefined()), nil
		}},
		{"clearResourceTimings", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LivePrimitive(vm.Undefined()), nil
		}},
		{"setResourceTimingBufferSize", 1, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LivePrimitive(vm.Undefined()), nil
		}},
	}
	for _, m := range methods {
		f, err := r.NativeFunction(m.name, m.length, false, m.body)
		if err != nil {
			return err
		}
		if err = set(m.name, vm.LiveValue{Object: f}); err != nil {
			return err
		}
	}
	navigation, err := object("type", 0.0, "redirectCount", 0.0)
	if err != nil {
		return err
	}
	if err = set("navigation", navigation); err != nil {
		return err
	}
	memory, err := object("jsHeapSizeLimit", liveCurrentSession.device().JSHeapSizeLimit,
		"totalJSHeapSize", liveCurrentSession.HeapTotal, "usedJSHeapSize", liveCurrentSession.HeapUsed)
	if err != nil {
		return err
	}
	if err = set("memory", memory); err != nil {
		return err
	}
	timing, err := object("navigationStart", origin, "fetchStart", origin, "responseEnd", origin)
	if err != nil {
		return err
	}
	if err = set("timing", timing); err != nil {
		return err
	}
	// EventCounts is maplike: iterable, size/get/has/entries. A plain object
	// broke the program's spread of it (row 263 "Invalid attempt to spread
	// non-iterable instance", Chrome ""). An empty realm Map has that shape;
	// no input events reach the hidden frame.
	counts := vm.LiveValue{}
	if mapCtor, err := r.Global.Get(str("Map")); err == nil && mapCtor.Object != nil {
		if ctor, ok := mapCtor.Object.(interface {
			Construct([]vm.LiveValue) (vm.LiveValue, error)
		}); ok {
			counts, err = ctor.Construct(nil)
			if err != nil {
				return err
			}
		}
	}
	if counts.Object == nil {
		if counts, err = object("size", 0.0); err != nil {
			return err
		}
	}
	if err = set("eventCounts", counts); err != nil {
		return err
	}
	if err = set("interactionCount", num(0)); err != nil {
		return err
	}
	toJSON, err := r.NativeFunction("toJSON", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return object("timeOrigin", origin)
	})
	if err != nil {
		return err
	}
	return set("toJSON", vm.LiveValue{Object: toJSON})
}

// liveFillCryptoRandomUUID: crypto.randomUUID() returns an RFC 4122 v4 string
// drawn from the realm's random source, as Chrome's does.
func liveFillCryptoRandomUUID(r *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	value, err := r.Global.Get(str("crypto"))
	if err != nil {
		return err
	}
	c, ok := value.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		return nil
	}
	if _, present, _ := c.OwnProperty(str("randomUUID")); present {
		return nil
	}
	f, err := r.NativeFunction("randomUUID", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		b := make([]byte, 16)
		for i := range b {
			b[i] = byte(r.Random() * 256)
		}
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		return str(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])), nil
	})
	if err != nil {
		return err
	}
	return c.Set(str("randomUUID"), vm.LiveValue{Object: f})
}

// linkLivePermissionsPrototype moves navigator.permissions.query onto the
// realm's Permissions.prototype and makes permissions inherit it. The program
// evaluates `class Blah extends Permissions.prototype.query {}` and reports
// the TypeError text: Chrome names the native function, ours named undefined
// (decrypted bodies row 165 / 333, stable across sessions, §11.72).
func linkLivePermissionsPrototype(r *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	navigator, err := r.Global.Get(str("navigator"))
	if err != nil || navigator.Object == nil {
		return err
	}
	permissionsValue, err := navigator.Object.Get(str("permissions"))
	if err != nil || permissionsValue.Object == nil {
		return err
	}
	permissions, ok := permissionsValue.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		return nil
	}
	ctor, err := r.Global.Get(str("Permissions"))
	if err != nil || ctor.Object == nil {
		return err
	}
	protoValue, err := ctor.Object.Get(str("prototype"))
	if err != nil {
		return err
	}
	proto, ok := protoValue.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		created, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		proto = created
		if owner, ok := ctor.Object.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		}); ok {
			if _, err = owner.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: proto}}); err != nil {
				return err
			}
		}
	}
	query, has, err := permissions.OwnProperty(str("query"))
	if err != nil {
		return err
	}
	if has {
		if _, err = permissions.Delete(str("query")); err != nil {
			return err
		}
		query.Enumerable, query.Writable, query.Configurable = true, true, true
		if _, err = proto.DefineOwnProperty(str("query"), query); err != nil {
			return err
		}
	}
	if present, _ := proto.Has(str("constructor")); !present {
		if _, err = proto.DefineOwnProperty(str("constructor"), vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}); err != nil {
			return err
		}
	}
	_, err = permissions.SetPrototypeOf(vm.LiveValue{Object: proto})
	return err
}
