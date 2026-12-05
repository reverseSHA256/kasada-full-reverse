package vm

import "fmt"

type LivePrototypeObject interface{ GetPrototypeOf() (LiveValue, error) }

// LiveInstanceOf preserves the observable @@hasInstance lookup and receiver.
// Native hosts expose that symbol method as a Go callable. This avoids using
// goja's non-conformant Proxy-constructor path as the production implementation.
func LiveInstanceOf(value, target LiveValue) (bool, error) {
	if target.Object == nil {
		return false, fmt.Errorf("instanceof target requires object host")
	}
	method, err := target.Object.Get(LiveHasInstanceKey())
	if err != nil {
		return false, err
	}
	if !liveNullish(method) {
		result, err := liveInvoke(method, target, []LiveValue{value})
		if err != nil {
			return false, err
		}
		return liveTruthy(result), nil
	}
	if _, ok := target.Object.(LiveCallable); !ok {
		return false, fmt.Errorf("instanceof requires callable host or @@hasInstance")
	}
	return LiveOrdinaryHasInstance(target, value)
}

// LiveOrdinaryHasInstance follows the bound target before checking a primitive
// left-hand value, so custom target @@hasInstance remains observable.
// Prototype traversal is through the host so Proxy getters/throws remain visible.
func LiveOrdinaryHasInstance(target, value LiveValue) (bool, error) {
	if _, ok := target.Object.(LiveCallable); !ok {
		return false, nil
	}
	if bound, ok := target.Object.(interface{ BoundTarget() LiveValue }); ok {
		return LiveInstanceOf(value, bound.BoundTarget())
	}
	if value.Object == nil {
		return false, nil
	}
	prototype, err := target.Object.Get(LivePrimitive(String("prototype")))
	if err != nil {
		return false, err
	}
	if prototype.Object == nil {
		return false, fmt.Errorf("instanceof prototype requires object host")
	}
	current := value
	for depth := 0; depth < 1<<20; depth++ {
		object, ok := current.Object.(LivePrototypeObject)
		if !ok {
			return false, fmt.Errorf("host object does not expose its prototype")
		}
		current, err = object.GetPrototypeOf()
		if err != nil {
			return false, err
		}
		if current.Object == nil {
			if liveNullish(current) {
				return false, nil
			}
			return false, fmt.Errorf("invalid host prototype value")
		}
		equal, err := liveStrictEqual(current, prototype)
		if err != nil {
			return false, err
		}
		if equal {
			return true, nil
		}
	}
	return false, fmt.Errorf("instanceof exceeds prototype traversal limit")
}
