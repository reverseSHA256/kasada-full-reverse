package vm

// Global Symbol constructor, well-known symbols and the realm registry.
// Observed identically in Node, goja and Frida QJS
// (evidence/2026-10-17/symbol/original/).
func (r *LiveCoreRealm) installSymbolConstructor() error {
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	symbol, err := r.NativeFunction("Symbol", 0, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		d := liveArgument(args, 0)
		if d.Object == nil && d.Symbol == nil && d.Primitive.Kind == KindUndefined {
			return LiveValue{Symbol: NewLiveSymbolWithoutDescription()}, nil
		}
		text, err := r.Coercion.ToString(d)
		if err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Symbol: NewLiveSymbol(text)}, nil
	})
	if err != nil {
		return err
	}
	frozen := LiveProperty{}
	for _, item := range []struct {
		name   string
		symbol *LiveSymbol
	}{{"asyncIterator", liveAsyncIteratorSymbol}, {"hasInstance", liveHasInstanceSymbol}, {"isConcatSpreadable", liveConcatSpreadableSymbol}, {"iterator", liveIteratorSymbol}, {"match", liveMatchSymbol}, {"matchAll", liveMatchAllSymbol}, {"replace", liveReplaceSymbol}, {"search", liveSearchSymbol}, {"species", liveSpeciesSymbol}, {"split", liveSplitSymbol}, {"toPrimitive", liveToPrimitiveSymbol}, {"toStringTag", liveToStringTagSymbol}, {"unscopables", liveUnscopablesSymbol}} {
		frozen.Value = LiveValue{Symbol: item.symbol}
		if _, err = symbol.DefineOwnProperty(key(item.name), frozen); err != nil {
			return err
		}
	}
	if _, err = symbol.DefineOwnProperty(key("prototype"), LiveProperty{Value: LiveValue{Object: r.SymbolPrototype}}); err != nil {
		return err
	}
	if err = r.define(r.SymbolPrototype, "constructor", LiveValue{Object: symbol}); err != nil {
		return err
	}
	registry := map[string]*LiveSymbol{}
	reverse := map[*LiveSymbol]string{}
	forFn, err := r.NativeFunction("for", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		text, err := r.Coercion.ToString(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		s, ok := registry[text]
		if !ok {
			s = NewLiveSymbol(text)
			registry[text], reverse[s] = s, text
		}
		return LiveValue{Symbol: s}, nil
	})
	if err != nil {
		return err
	}
	keyFor, err := r.NativeFunction("keyFor", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		s := liveArgument(args, 0).Symbol
		if s == nil {
			return LiveValue{}, r.Coercion.typeError("keyFor argument is not a symbol")
		}
		if text, ok := reverse[s]; ok {
			return key(text), nil
		}
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(symbol, "for", LiveValue{Object: forFn}); err != nil {
		return err
	}
	if err = r.define(symbol, "keyFor", LiveValue{Object: keyFor}); err != nil {
		return err
	}
	return r.define(r.Global, "Symbol", LiveValue{Object: symbol})
}
