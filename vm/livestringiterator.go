package vm

// String.prototype[@@iterator] yields code points (surrogate pairs grouped),
// observed via Array.from("ab😀") -> ["a","b","😀"]
// (evidence/2026-10-17/arrayfrom/original/). A String Iterator object exposes a
// next() closure over the receiver's UTF-16 units.
func (r *LiveCoreRealm) installStringIterator() error {
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	proto, err := NewLiveOrdinaryObject(LiveValue{Object: r.IteratorPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if _, err = proto.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: str("String Iterator"), Configurable: true}); err != nil {
		return err
	}
	iterator, err := r.NativeFunction("[Symbol.iterator]", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if liveNullish(this) {
			return LiveValue{}, r.Coercion.typeError("String.prototype[Symbol.iterator] called on null or undefined")
		}
		text, err := r.Coercion.ToString(this)
		if err != nil {
			return LiveValue{}, err
		}
		units := UTF16Units(text)
		pos := 0
		it, err := NewLiveOrdinaryObject(LiveValue{Object: proto}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		next, err := r.NativeFunction("next", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
			if pos >= len(units) {
				return r.iteratorResult(LivePrimitive(Undefined()), true)
			}
			start := pos
			u := units[pos]
			pos++
			if u >= 0xD800 && u <= 0xDBFF && pos < len(units) && units[pos] >= 0xDC00 && units[pos] <= 0xDFFF {
				pos++
			}
			return r.iteratorResult(str(UTF16String(units[start:pos])), false)
		})
		if err != nil {
			return LiveValue{}, err
		}
		if err = r.define(it, "next", LiveValue{Object: next}); err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: it}, nil
	})
	if err != nil {
		return err
	}
	_, err = r.StringPrototype.DefineOwnProperty(LiveIteratorKey(), LiveProperty{Value: LiveValue{Object: iterator}, Writable: true, Configurable: true})
	return err
}
