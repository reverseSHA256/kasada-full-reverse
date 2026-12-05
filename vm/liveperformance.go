package vm

import "fmt"

// LivePerformance mirrors the observed Node v24.21.0 host shape read by the
// ips.js bootstrap: an enumerable/configurable global accessor returning one
// Performance instance, whose inherited prototype method now is
// writable/enumerable/configurable, has length 0 and rejects foreign receivers.
// The clock is an explicit host input; without one, a branded call is an
// explicit unsupported boundary rather than an invented timestamp.
type LivePerformance struct {
	Prototype *LiveOrdinaryObject
	Instance  *LiveOrdinaryObject
	Now       *LiveFunction
}

func InstallLivePerformance(r *LiveCoreRealm, clock func() (float64, error)) (*LivePerformance, error) {
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	proto, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	instance, err := NewLiveOrdinaryObject(LiveValue{Object: proto}, r.Coercion)
	if err != nil {
		return nil, err
	}
	now, err := r.NativeFunction("now", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if this.Object != LiveObject(instance) {
			return LiveValue{}, r.Coercion.TypeError("Illegal invocation")
		}
		if clock == nil {
			return LiveValue{}, fmt.Errorf("performance.now clock host is not established")
		}
		ms, err := clock()
		if err != nil {
			return LiveValue{}, err
		}
		return LivePrimitive(Number(ms)), nil
	})
	if err != nil {
		return nil, err
	}
	if ok, err := proto.DefineOwnProperty(key("now"), LiveProperty{Value: LiveValue{Object: now}, Writable: true, Enumerable: true, Configurable: true}); err != nil || !ok {
		return nil, fmt.Errorf("define Performance.prototype.now: %v", err)
	}
	current := LiveValue{Object: instance}
	getter, err := r.NativeFunction("get performance", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { return current, nil })
	if err != nil {
		return nil, err
	}
	// Observed Node behavior: assignment keeps the accessor and replaces the
	// value returned by later reads.
	setter, err := r.NativeFunction("set performance", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		current = LivePrimitive(Undefined())
		if len(args) > 0 {
			current = args[0]
		}
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		return nil, err
	}
	if ok, err := r.Global.DefineOwnProperty(key("performance"), LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}, Setter: LiveValue{Object: setter}, Enumerable: true, Configurable: true}); err != nil || !ok {
		return nil, fmt.Errorf("define global performance: %v", err)
	}
	return &LivePerformance{Prototype: proto, Instance: instance, Now: now}, nil
}
