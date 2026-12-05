package main

// navigator.plugins / navigator.mimeTypes must inherit from the SAME realm's
// PluginArray.prototype / MimeTypeArray.prototype. The live program checks
// `PluginArray.prototype !== navigator.plugins.__proto__` in both realms
// (step ~347072); Chrome answers false, ours answered true because the
// collections had a separate prototype (decrypted real body rows 31/58,
// remaining.md §11.71). Members already on the old prototype are carried over.

import "github.com/reverseSHA256/kasada-full-reverse/vm"

func linkLiveCollectionPrototypes(r *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	navigator, err := r.Global.Get(str("navigator"))
	if err != nil || navigator.Object == nil {
		return err
	}
	for _, pair := range [][2]string{{"plugins", "PluginArray"}, {"mimeTypes", "MimeTypeArray"}} {
		collection, err := navigator.Object.Get(str(pair[0]))
		if err != nil || collection.Object == nil {
			continue
		}
		target, ok := collection.Object.(*vm.LiveOrdinaryObject)
		if !ok {
			continue
		}
		ctor, err := r.Global.Get(str(pair[1]))
		if err != nil || ctor.Object == nil {
			continue
		}
		protoValue, err := ctor.Object.Get(str("prototype"))
		if err != nil || protoValue.Object == nil {
			continue
		}
		proto, ok := protoValue.Object.(*vm.LiveOrdinaryObject)
		if !ok {
			continue
		}
		old, err := target.GetPrototypeOf()
		if err != nil {
			return err
		}
		if old.Object == proto {
			continue
		}
		if oldProto, ok := old.Object.(*vm.LiveOrdinaryObject); ok && old.Object != r.ObjectPrototype {
			keys, err := oldProto.OrdinaryOwnKeys()
			if err != nil {
				return err
			}
			for _, key := range keys {
				if has, _ := proto.Has(key); has && !(key.Object == nil && key.Symbol == nil && key.Primitive.Str == "constructor") {
					continue
				}
				if key.Object == nil && key.Symbol == nil && key.Primitive.Str == "constructor" {
					continue
				}
				property, present, err := oldProto.OwnProperty(key)
				if err != nil || !present {
					continue
				}
				if _, err = proto.DefineOwnProperty(key, property); err != nil {
					return err
				}
			}
		}
		if _, err = target.SetPrototypeOf(protoValue); err != nil {
			return err
		}
	}
	return nil
}
