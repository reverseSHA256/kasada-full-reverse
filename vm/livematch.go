package vm

// String.prototype.match and RegExp.prototype[@@match]. The 904 program reads
// the time-zone name out of Date.prototype.toString with a match, so the realm
// needs them. Behaviour was recorded by running the ORIGINAL engines over a
// fixed case matrix (vm/testdata/livematch-original.json); Node is the
// baseline and goja agreed on every case.
func (r *LiveCoreRealm) stringMatch(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("String.prototype.match called on null or undefined")
	}
	pattern := liveArgument(args, 0)
	if !liveNullish(pattern) {
		method, err := r.GetProperty(pattern, LiveMatchKey())
		if err != nil {
			return LiveValue{}, err
		}
		if !liveNullish(method) {
			if !liveIsCallable(method) {
				return LiveValue{}, r.Coercion.typeError("@@match is not callable")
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
	method, err := r.GetProperty(rx, LiveMatchKey())
	if err != nil {
		return LiveValue{}, err
	}
	if !liveIsCallable(method) {
		return LiveValue{}, r.Coercion.typeError("@@match is not callable")
	}
	return liveInvoke(method, rx, []LiveValue{LivePrimitive(String(text))})
}

// regExpMatch is RegExp.prototype[@@match]: the exec result for a non-global
// regexp, or an array of matched strings for a global one, with lastIndex reset
// first and advanced past an empty match so the loop terminates.
func (r *LiveCoreRealm) regExpMatch(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		return LiveValue{}, r.Coercion.typeError(liveIncompatibleReceiver("RegExp.prototype.@@match", r, liveArgument(args, 0)))
	}
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	flagsValue, err := receiver.Object.Get(LivePrimitive(String("flags")))
	if err != nil {
		return LiveValue{}, err
	}
	flags, err := r.Coercion.ToString(flagsValue)
	if err != nil {
		return LiveValue{}, err
	}
	global, unicode := false, false
	for _, unit := range UTF16Units(flags) {
		if unit == 'g' {
			global = true
		}
		if unit == 'u' || unit == 'v' {
			unicode = true
		}
	}
	if !global {
		return r.regExpExec(receiver, text)
	}
	lastIndex := LivePrimitive(String("lastIndex"))
	if err = receiver.Object.Set(lastIndex, LivePrimitive(Number(0))); err != nil {
		return LiveValue{}, err
	}
	matches := []LiveValue{}
	units := UTF16Units(text)
	for {
		result, err := r.regExpExec(receiver, text)
		if err != nil {
			return LiveValue{}, err
		}
		if result.Object == nil {
			if len(matches) == 0 {
				return LivePrimitive(Null()), nil
			}
			return r.arrayValues(matches)
		}
		first, err := result.Object.Get(LivePrimitive(String("0")))
		if err != nil {
			return LiveValue{}, err
		}
		matched, err := r.Coercion.ToString(first)
		if err != nil {
			return LiveValue{}, err
		}
		matches = append(matches, LivePrimitive(String(matched)))
		if matched != "" {
			continue
		}
		// An empty match would otherwise repeat forever; the original advances
		// lastIndex by one code point (two units for a surrogate pair under a
		// unicode flag) exactly here.
		current, err := receiver.Object.Get(lastIndex)
		if err != nil {
			return LiveValue{}, err
		}
		index, err := r.toLength(current)
		if err != nil {
			return LiveValue{}, err
		}
		next := index + 1
		if unicode && int(index) >= 0 && int(index)+1 < len(units) {
			high, low := units[int(index)], units[int(index)+1]
			if high >= 0xd800 && high <= 0xdbff && low >= 0xdc00 && low <= 0xdfff {
				next = index + 2
			}
		}
		if err = receiver.Object.Set(lastIndex, LivePrimitive(Number(next))); err != nil {
			return LiveValue{}, err
		}
	}
}

// liveIncompatibleReceiver reproduces V8's wording for a builtin applied to a
// receiver of the wrong kind, including the stringified receiver.
func liveIncompatibleReceiver(method string, r *LiveCoreRealm, receiver LiveValue) string {
	text := "undefined"
	if described, err := r.Coercion.ToString(receiver); err == nil {
		text = described
	}
	return "Method " + method + " called on incompatible receiver " + text
}

func (r *LiveCoreRealm) installMatch() error {
	match, err := r.NativeFunction("[Symbol.match]", 1, false, r.regExpMatch)
	if err != nil {
		return err
	}
	if _, err = r.RegExpPrototype.DefineOwnProperty(LiveMatchKey(),
		LiveProperty{Value: LiveValue{Object: match}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	stringMatch, err := r.NativeFunction("match", 1, false, r.stringMatch)
	if err != nil {
		return err
	}
	return r.define(r.StringPrototype, "match", LiveValue{Object: stringMatch})
}
