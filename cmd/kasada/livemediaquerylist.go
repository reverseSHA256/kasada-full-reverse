package main

import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// MediaQueryList shape and brand checks measured in installed real Chrome 155:
// evidence/2026-10-21/sso-reload/measure-mql-{descriptors,calls}/. Query results
// stay fixed; dynamic viewport changes and a complete DOM event system are not
// modeled. EventTarget retains the fixture's declared dispatcher boundary.
type liveMediaQueryListCtor struct{ *vm.LiveFunction }

func (c *liveMediaQueryListCtor) Construct([]vm.LiveValue) (vm.LiveValue, error) {
	return vm.LiveValue{}, c.Coercion.TypeError("Failed to construct 'MediaQueryList': Illegal constructor")
}

func liveMediaQueryListFactory(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (func(string, bool) (vm.LiveValue, error), error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef, null := vm.LivePrimitive(vm.Undefined()), vm.LivePrimitive(vm.Null())
	type state struct {
		query    string
		matches  bool
		onchange vm.LiveValue
	}
	states := map[vm.LiveObject]*state{}
	parent := vm.LiveValue{Object: r.ObjectPrototype}
	event, err := r.Global.Get(str("EventTarget"))
	if err != nil {
		return nil, err
	}
	if event.Object != nil {
		parent, err = event.Object.Get(str("prototype"))
		if err != nil {
			return nil, err
		}
		if parent.Object == nil {
			return nil, fmt.Errorf("EventTarget has no prototype for MediaQueryList")
		}
	}
	proto, err := vm.NewLiveOrdinaryObject(parent, r.Coercion)
	if err != nil {
		return nil, err
	}
	lookup := func(receiver vm.LiveValue) (*state, error) {
		s := states[receiver.Object]
		if s == nil {
			return nil, r.Coercion.TypeError("Illegal invocation")
		}
		return s, nil
	}
	for _, key := range []string{"media", "matches", "onchange"} {
		name := key
		getter, e := r.NativeFunction("get "+name, 0, false, func(receiver vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			s, e := lookup(receiver)
			if e != nil {
				return vm.LiveValue{}, e
			}
			switch name {
			case "media":
				return str(s.query), nil
			case "matches":
				return vm.LivePrimitive(vm.Bool(s.matches)), nil
			default:
				return s.onchange, nil
			}
		})
		if e != nil {
			return nil, e
		}
		d := vm.LiveProperty{Accessor: true, Getter: vm.LiveValue{Object: getter}, Setter: undef, Enumerable: true, Configurable: true}
		if name == "onchange" {
			setter, e := r.NativeFunction("set onchange", 1, false, func(receiver vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				s, e := lookup(receiver)
				if e != nil {
					return vm.LiveValue{}, e
				}
				s.onchange = null
				if len(args) > 0 {
					if _, ok := args[0].Object.(vm.LiveCallable); ok {
						s.onchange = args[0]
					}
				}
				return undef, nil
			})
			if e != nil {
				return nil, e
			}
			d.Setter = vm.LiveValue{Object: setter}
		}
		if accepted, e := proto.DefineOwnProperty(str(name), d); e != nil || !accepted {
			return nil, fmt.Errorf("MediaQueryList %s descriptor refused: %v", name, e)
		}
	}
	for _, key := range []string{"addListener", "removeListener"} {
		name := key
		method, e := r.NativeFunction(name, 1, false, func(receiver vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			s, e := lookup(receiver)
			if e != nil {
				return vm.LiveValue{}, e
			}
			record("mediaQueryList."+name, []vm.LiveValue{str(s.query)})
			return undef, nil
		})
		if e != nil {
			return nil, e
		}
		if _, e = proto.DefineOwnProperty(str(name), vm.LiveProperty{Value: vm.LiveValue{Object: method}, Writable: true, Enumerable: true, Configurable: true}); e != nil {
			return nil, e
		}
	}
	function, err := r.NativeFunction("MediaQueryList", 0, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
	})
	if err != nil {
		return nil, err
	}
	ctor := vm.LiveValue{Object: &liveMediaQueryListCtor{function}}
	if _, err = function.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: proto}}); err != nil {
		return nil, err
	}
	if _, err = proto.DefineOwnProperty(str("constructor"), vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}); err != nil {
		return nil, err
	}
	if _, err = proto.DefineOwnProperty(vm.LiveToStringTagKey(), vm.LiveProperty{Value: str("MediaQueryList"), Configurable: true}); err != nil {
		return nil, err
	}
	if _, err = r.Global.DefineOwnProperty(str("MediaQueryList"), vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}); err != nil {
		return nil, err
	}
	return func(query string, matches bool) (vm.LiveValue, error) {
		list, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: proto}, r.Coercion)
		if e != nil {
			return vm.LiveValue{}, e
		}
		states[list] = &state{query: query, matches: matches, onchange: null}
		return vm.LiveValue{Object: list}, nil
	}, nil
}
