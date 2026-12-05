package main

import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// A real PermissionStatus object.
//
// navigator.permissions.query resolved a bare {state,name,onchange} plain
// object. MEASURED in real Chrome 155 (evidence/2026-10-21/permstatus/): a real
// PermissionStatus has ZERO own properties — name, state and onchange are
// GETTERS on PermissionStatus.prototype, which chains to EventTarget.prototype
// (addEventListener/dispatchEvent/removeEventListener/when). The permissions
// collector encodes that shape: the /tl body's 27-element permission array is
// -2 per entry in a real browser and was -4 for us, and the grouped permission
// census ({"d":...,"g":...,"p":...,"T":...}) was absent entirely. Both derive
// from the object the program gets back from query(), so the plain object was
// the cause.
//
// Built exactly like MediaQueryList (livemediaquerylist.go): a prototype on
// EventTarget with per-instance state looked up from a map, so instances carry
// no own properties, as measured.
// livePermissionStatusNew builds a PermissionStatus instance; set by the
// fixture install once EventTarget exists, read by the permissions.query
// handler. nil before install, in which case the handler keeps its old plain
// object (so nothing breaks if the factory was not initialised).
var livePermissionStatusNew func(name, state string) (vm.LiveValue, error)

type livePermissionStatusState struct {
	name     string
	state    string
	onchange vm.LiveValue
}

func livePermissionStatusFactory(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (func(name, state string) (vm.LiveValue, error), error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef, null := vm.LivePrimitive(vm.Undefined()), vm.LivePrimitive(vm.Null())
	states := map[vm.LiveObject]*livePermissionStatusState{}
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
			return nil, fmt.Errorf("EventTarget has no prototype for PermissionStatus")
		}
	}
	proto, err := vm.NewLiveOrdinaryObject(parent, r.Coercion)
	if err != nil {
		return nil, err
	}
	lookup := func(receiver vm.LiveValue) (*livePermissionStatusState, error) {
		s := states[receiver.Object]
		if s == nil {
			return nil, r.Coercion.TypeError("Illegal invocation")
		}
		return s, nil
	}
	// name, state, onchange as prototype getters, in Chrome's measured order.
	for _, key := range []string{"name", "state", "onchange"} {
		name := key
		getter, e := r.NativeFunction("get "+name, 0, false, func(receiver vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			s, e := lookup(receiver)
			if e != nil {
				return vm.LiveValue{}, e
			}
			switch name {
			case "name":
				return str(s.name), nil
			case "state":
				return str(s.state), nil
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
			return nil, fmt.Errorf("PermissionStatus %s descriptor refused: %v", name, e)
		}
	}
	function, err := r.NativeFunction("PermissionStatus", 0, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
	})
	if err != nil {
		return nil, err
	}
	ctor := vm.LiveValue{Object: function}
	if _, err = function.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: proto}}); err != nil {
		return nil, err
	}
	if _, err = proto.DefineOwnProperty(str("constructor"), vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}); err != nil {
		return nil, err
	}
	if _, err = proto.DefineOwnProperty(vm.LiveToStringTagKey(), vm.LiveProperty{Value: str("PermissionStatus"), Configurable: true}); err != nil {
		return nil, err
	}
	if _, err = r.Global.DefineOwnProperty(str("PermissionStatus"), vm.LiveProperty{Value: ctor, Writable: true, Configurable: true}); err != nil {
		return nil, err
	}
	return func(name, state string) (vm.LiveValue, error) {
		instance, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: proto}, r.Coercion)
		if e != nil {
			return vm.LiveValue{}, e
		}
		states[instance] = &livePermissionStatusState{name: name, state: state, onchange: null}
		return vm.LiveValue{Object: instance}, nil
	}, nil
}
