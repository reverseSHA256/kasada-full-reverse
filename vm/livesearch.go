package vm

// String.prototype.search and RegExp.prototype[@@search]. The real 904 program
// reads "…".search, so the Go realm needs them to keep matching the original.
// Behaviour was recorded by running the ORIGINAL engines over a fixed case
// matrix (vm/testdata/livesearch-original.json); Node is the baseline and
// goja agreed on every case.

// stringSearch is String.prototype.search: dispatch to @@search when the
// argument has one, otherwise compile the argument as a RegExp and use the
// prototype's @@search. Coercion order is observable, so it is preserved.
func (r *LiveCoreRealm) stringSearch(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("String.prototype.search called on null or undefined")
	}
	pattern := liveArgument(args, 0)
	if !liveNullish(pattern) {
		method, err := r.GetProperty(pattern, LiveSearchKey())
		if err != nil {
			return LiveValue{}, err
		}
		if !liveNullish(method) {
			if !liveIsCallable(method) {
				return LiveValue{}, r.Coercion.typeError("@@search is not callable")
			}
			return liveInvoke(method, pattern, []LiveValue{receiver})
		}
	}
	text, err := r.Coercion.ToString(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	rx, err := r.newRegExp(pattern, LivePrimitive(Undefined()))
	if err != nil {
		return LiveValue{}, err
	}
	method, err := r.GetProperty(rx, LiveSearchKey())
	if err != nil {
		return LiveValue{}, err
	}
	if !liveIsCallable(method) {
		return LiveValue{}, r.Coercion.typeError("@@search is not callable")
	}
	return liveInvoke(method, rx, []LiveValue{LivePrimitive(String(text))})
}

// regExpSearch is RegExp.prototype[@@search]. lastIndex is zeroed before the
// match and restored afterwards unless exec changed it to the same value, which
// is why both reads are kept rather than assumed.
func (r *LiveCoreRealm) regExpSearch(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		return LiveValue{}, r.Coercion.typeError(liveIncompatibleReceiver("RegExp.prototype.@", r, liveArgument(args, 0)))
	}
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	key := LivePrimitive(String("lastIndex"))
	previous, err := receiver.Object.Get(key)
	if err != nil {
		return LiveValue{}, err
	}
	zero := LivePrimitive(Number(0))
	same, err := liveSameValue(previous, zero)
	if err != nil {
		return LiveValue{}, err
	}
	if !same {
		if err = receiver.Object.Set(key, zero); err != nil {
			return LiveValue{}, err
		}
	}
	result, err := r.regExpExec(receiver, text)
	if err != nil {
		return LiveValue{}, err
	}
	current, err := receiver.Object.Get(key)
	if err != nil {
		return LiveValue{}, err
	}
	same, err = liveSameValue(current, previous)
	if err != nil {
		return LiveValue{}, err
	}
	if !same {
		if err = receiver.Object.Set(key, previous); err != nil {
			return LiveValue{}, err
		}
	}
	if result.Object == nil {
		return LivePrimitive(Number(-1)), nil
	}
	return result.Object.Get(LivePrimitive(String("index")))
}

func (r *LiveCoreRealm) installSearch() error {
	search, err := r.NativeFunction("[Symbol.search]", 1, false, r.regExpSearch)
	if err != nil {
		return err
	}
	if _, err = r.RegExpPrototype.DefineOwnProperty(LiveSearchKey(),
		LiveProperty{Value: LiveValue{Object: search}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	stringSearch, err := r.NativeFunction("search", 1, false, r.stringSearch)
	if err != nil {
		return err
	}
	return r.define(r.StringPrototype, "search", LiveValue{Object: stringSearch})
}
