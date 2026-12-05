package main

// window.visualViewport and navigator.userActivation, as Chrome exposes them
// inside the hidden 0x0 /fp iframe. Rows that read them were null in ours and
// numbers/booleans in the decrypted real body (§11.71): visualViewport
// width/height 0 (rows 214, 284, 420), offsets and page origin 0 (162, 287,
// 352, 372), scale 1 (340); userActivation hasBeenActive/isActive false
// (210, 351) — no user gesture reaches the frame.

import "github.com/reverseSHA256/kasada-full-reverse/vm"

func installLiveViewport(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	accessorObject := func(fields []struct {
		name  string
		value vm.LiveValue
	}, api string, existing vm.LiveValue) (*vm.LiveOrdinaryObject, error) {
		o, ok := existing.Object.(*vm.LiveOrdinaryObject)
		if !ok {
			created, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return nil, err
			}
			o = created
		}
		for _, f := range fields {
			if has, _ := o.Has(str(f.name)); has {
				continue
			}
			held, name := f.value, f.name
			getter, err := r.NativeFunction("get "+name, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record(api+"."+name, nil)
				return held, nil
			})
			if err != nil {
				return nil, err
			}
			if _, err = o.DefineOwnProperty(str(name), vm.LiveProperty{Accessor: true,
				Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		}
		return o, nil
	}
	num := func(f float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(f)) }
	type field = struct {
		name  string
		value vm.LiveValue
	}
	width, height := bootstrapWindowGetters["innerWidth"], bootstrapWindowGetters["innerHeight"]
	existingViewport, _ := r.Global.Get(str("visualViewport"))
	viewport, err := accessorObject([]field{{"offsetLeft", num(0)}, {"offsetTop", num(0)},
		{"pageLeft", num(0)}, {"pageTop", num(0)}, {"width", num(width)},
		{"height", num(height)}, {"scale", num(1)}, {"onresize", vm.LivePrimitive(vm.Null())},
		{"onscroll", vm.LivePrimitive(vm.Null())}, {"onscrollend", vm.LivePrimitive(vm.Null())}}, "visualViewport", existingViewport)
	if err != nil {
		return err
	}
	if has, _ := r.Global.Has(str("visualViewport")); !has {
		if _, err = r.Global.DefineOwnProperty(str("visualViewport"), vm.LiveProperty{
			Value: vm.LiveValue{Object: viewport}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	} else if current, _ := r.Global.Get(str("visualViewport")); current.Object == nil {
		if err = r.Global.Set(str("visualViewport"), vm.LiveValue{Object: viewport}); err != nil {
			return err
		}
	}
	// BarProp.visible: true in Chrome for every bar of a normal browsing
	// context (decrypted real bodies: toolbar/scrollbars/personalbar… checks
	// are true; ours read undefined → false, rows 6/113/186/220/396/454).
	for _, bar := range []string{"locationbar", "menubar", "personalbar", "scrollbars", "statusbar", "toolbar"} {
		existing, _ := r.Global.Get(str(bar))
		if existing.Object == nil {
			continue
		}
		if _, err := accessorObject([]field{{"visible", vm.LivePrimitive(vm.Bool(true))}}, bar, existing); err != nil {
			return err
		}
	}
	navigator, err := r.Global.Get(str("navigator"))
	if err != nil || navigator.Object == nil {
		return err
	}
	current, _ := navigator.Object.Get(str("userActivation"))
	activation, err := accessorObject([]field{{"hasBeenActive", vm.LivePrimitive(vm.Bool(false))},
		{"isActive", vm.LivePrimitive(vm.Bool(false))}}, "navigator.userActivation", current)
	if err != nil || current.Object != nil {
		return err
	}
	if owner, ok := navigator.Object.(interface {
		DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
	}); ok {
		_, err = owner.DefineOwnProperty(str("userActivation"), vm.LiveProperty{
			Value: vm.LiveValue{Object: activation}, Writable: true, Enumerable: true, Configurable: true})
	}
	return err
}
