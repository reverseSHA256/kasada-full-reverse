package vm

import "strconv"

// Set, Map, WeakMap and WeakSet. The 904 program constructs Set and WeakMap;
// Map and WeakSet share the implementation. Behaviour and error wording were
// recorded by running the ORIGINAL engines over a fixed case matrix
// (vm/testdata/livecollections-original.json); Node is the baseline.
//
// Keying is SameValueZero through liveMapKeyOf, so every NaN shares a key and
// both zeros share a key, while objects and symbols keep their identity. Weak
// collections hold strong references here: this realm has no garbage collector,
// and the program only ever reads back keys it still holds.

type liveCollectionEntry struct {
	key, value LiveValue
	present    bool
}

type LiveCollection struct {
	*LiveOrdinaryObject
	kind    string // "Set", "Map", "WeakMap", "WeakSet"
	entries []liveCollectionEntry
	index   map[liveMapKey]int
}

func (c *LiveCollection) weak() bool { return c.kind == "WeakMap" || c.kind == "WeakSet" }

func (c *LiveCollection) lookup(key LiveValue) (int, bool, error) {
	k, err := liveMapKeyOf(key)
	if err != nil {
		return 0, false, err
	}
	position, ok := c.index[k]
	if !ok || !c.entries[position].present {
		return 0, false, nil
	}
	return position, true, nil
}

func (c *LiveCollection) store(key, value LiveValue) error {
	k, err := liveMapKeyOf(key)
	if err != nil {
		return err
	}
	if position, ok := c.index[k]; ok && c.entries[position].present {
		c.entries[position].value = value
		return nil
	}
	c.entries = append(c.entries, liveCollectionEntry{key: key, value: value, present: true})
	c.index[k] = len(c.entries) - 1
	return nil
}

func (c *LiveCollection) size() int {
	count := 0
	for _, entry := range c.entries {
		if entry.present {
			count++
		}
	}
	return count
}

func (r *LiveCoreRealm) newCollection(kind string, prototype *LiveOrdinaryObject) (*LiveCollection, error) {
	o, err := NewLiveOrdinaryObject(LiveValue{Object: prototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	c := &LiveCollection{LiveOrdinaryObject: o, kind: kind, index: map[liveMapKey]int{}}
	o.identity = c
	return c, nil
}

func (r *LiveCoreRealm) collectionReceiver(kind string, this LiveValue, method string) (*LiveCollection, error) {
	c, ok := this.Object.(*LiveCollection)
	if !ok || c.kind != kind {
		return nil, r.Coercion.typeError("Method " + kind + ".prototype." + method +
			" called on incompatible receiver " + liveReceiverText(r, this))
	}
	return c, nil
}

func liveReceiverText(r *LiveCoreRealm, v LiveValue) string {
	if text, err := r.Coercion.ToString(v); err == nil {
		return text
	}
	return "undefined"
}

// weakKey enforces the observed rule: a weak key must be an object or symbol,
// and a non-object key makes set/add throw while get/has/delete answer falsey.
func (r *LiveCoreRealm) weakKey(c *LiveCollection, key LiveValue, writing bool) (bool, error) {
	if key.Object != nil || key.Symbol != nil {
		return true, nil
	}
	if !writing {
		return false, nil
	}
	if c.kind == "WeakMap" {
		return false, r.Coercion.typeError("Invalid value used as weak map key")
	}
	return false, r.Coercion.typeError("Invalid value used in weak set")
}

func (r *LiveCoreRealm) installCollections() error {
	for _, spec := range []struct {
		kind   string
		tagged bool
	}{{"Set", true}, {"Map", true}, {"WeakMap", false}, {"WeakSet", false}} {
		kind, keyed := spec.kind, spec.kind == "Map" || spec.kind == "WeakMap"
		prototype, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		if _, err = prototype.DefineOwnProperty(LiveToStringTagKey(),
			LiveProperty{Value: LivePrimitive(String(kind)), Configurable: true}); err != nil {
			return err
		}
		// Construction requires new; a plain call throws, as observed.
		constructor, err := r.NativeFunction(kind, 0, true, func(LiveValue, []LiveValue) (LiveValue, error) {
			return LiveValue{}, r.Coercion.typeError("Constructor " + kind + " requires 'new'")
		})
		if err != nil {
			return err
		}
		constructor.construct = func(args []LiveValue) (LiveValue, error) {
			c, err := r.newCollection(kind, prototype)
			if err != nil {
				return LiveValue{}, err
			}
			source := liveArgument(args, 0)
			if liveNullish(source) {
				return LiveValue{Object: c}, nil
			}
			items, err := r.iterateForCombinator(source)
			if err != nil {
				return LiveValue{}, err
			}
			for _, item := range items {
				// A Set stores the element as both key and value, exactly as add
				// does; storing undefined made iteration and forEach yield nothing.
				key, value := item, item
				if keyed {
					if item.Object == nil {
						return LiveValue{}, r.Coercion.typeError("Iterator value " +
							liveReceiverText(r, item) + " is not an entry object")
					}
					if key, err = item.Object.Get(LivePrimitive(String("0"))); err != nil {
						return LiveValue{}, err
					}
					if value, err = item.Object.Get(LivePrimitive(String("1"))); err != nil {
						return LiveValue{}, err
					}
				}
				if c.weak() {
					ok, err := r.weakKey(c, key, true)
					if err != nil {
						return LiveValue{}, err
					}
					if !ok {
						continue
					}
				}
				if err = c.store(key, value); err != nil {
					return LiveValue{}, err
				}
			}
			return LiveValue{Object: c}, nil
		}
		if _, err = constructor.DefineOwnProperty(LivePrimitive(String("prototype")),
			LiveProperty{Value: LiveValue{Object: prototype}}); err != nil {
			return err
		}
		if err = r.define(prototype, "constructor", LiveValue{Object: constructor}); err != nil {
			return err
		}
		if err = r.installCollectionMethods(kind, keyed, prototype); err != nil {
			return err
		}
		if !c0weak(kind) {
			// size is an accessor on Set/Map only; WeakMap/WeakSet have none.
			getter, err := r.NativeFunction("get size", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "size")
				if err != nil {
					return LiveValue{}, err
				}
				return LivePrimitive(Number(float64(c.size()))), nil
			})
			if err != nil {
				return err
			}
			if _, err = prototype.DefineOwnProperty(LivePrimitive(String("size")),
				LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}, Configurable: true}); err != nil {
				return err
			}
		}
		if err = r.define(r.Global, kind, LiveValue{Object: constructor}); err != nil {
			return err
		}
	}
	return nil
}

func c0weak(kind string) bool { return kind == "WeakMap" || kind == "WeakSet" }

func (r *LiveCoreRealm) installCollectionMethods(kind string, keyed bool, prototype *LiveOrdinaryObject) error {
	type method struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}
	methods := []method{
		{"has", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			c, err := r.collectionReceiver(kind, this, "has")
			if err != nil {
				return LiveValue{}, err
			}
			key := liveArgument(args, 0)
			if c.weak() {
				ok, err := r.weakKey(c, key, false)
				if err != nil || !ok {
					return LivePrimitive(Bool(false)), err
				}
			}
			_, found, err := c.lookup(key)
			return LivePrimitive(Bool(found)), err
		}},
		{"delete", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			c, err := r.collectionReceiver(kind, this, "delete")
			if err != nil {
				return LiveValue{}, err
			}
			key := liveArgument(args, 0)
			if c.weak() {
				ok, err := r.weakKey(c, key, false)
				if err != nil || !ok {
					return LivePrimitive(Bool(false)), err
				}
			}
			position, found, err := c.lookup(key)
			if err != nil || !found {
				return LivePrimitive(Bool(false)), err
			}
			c.entries[position].present = false
			return LivePrimitive(Bool(true)), nil
		}},
	}
	if keyed {
		methods = append(methods,
			method{"get", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "get")
				if err != nil {
					return LiveValue{}, err
				}
				key := liveArgument(args, 0)
				if c.weak() {
					ok, err := r.weakKey(c, key, false)
					if err != nil || !ok {
						return LivePrimitive(Undefined()), err
					}
				}
				position, found, err := c.lookup(key)
				if err != nil || !found {
					return LivePrimitive(Undefined()), err
				}
				return c.entries[position].value, nil
			}},
			method{"set", 2, func(this LiveValue, args []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "set")
				if err != nil {
					return LiveValue{}, err
				}
				key := liveArgument(args, 0)
				if c.weak() {
					if _, err = r.weakKey(c, key, true); err != nil {
						return LiveValue{}, err
					}
				}
				if err = c.store(key, liveArgument(args, 1)); err != nil {
					return LiveValue{}, err
				}
				return this, nil
			}})
	} else {
		methods = append(methods,
			method{"add", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "add")
				if err != nil {
					return LiveValue{}, err
				}
				key := liveArgument(args, 0)
				if c.weak() {
					if _, err = r.weakKey(c, key, true); err != nil {
						return LiveValue{}, err
					}
				}
				if err = c.store(key, key); err != nil {
					return LiveValue{}, err
				}
				return this, nil
			}})
	}
	if !c0weak(kind) {
		methods = append(methods,
			method{"clear", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "clear")
				if err != nil {
					return LiveValue{}, err
				}
				c.entries, c.index = nil, map[liveMapKey]int{}
				return LivePrimitive(Undefined()), nil
			}},
			method{"forEach", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
				c, err := r.collectionReceiver(kind, this, "forEach")
				if err != nil {
					return LiveValue{}, err
				}
				callback := liveArgument(args, 0)
				if !liveIsCallable(callback) {
					return LiveValue{}, r.liveNotAFunction(callback)
				}
				thisArg := liveArgument(args, 1)
				for position := 0; position < len(c.entries); position++ {
					if !c.entries[position].present {
						continue
					}
					entry := c.entries[position]
					if _, err = liveInvoke(callback, thisArg,
						[]LiveValue{entry.value, entry.key, this}); err != nil {
						return LiveValue{}, err
					}
				}
				return LivePrimitive(Undefined()), nil
			}})
	}
	for _, item := range methods {
		body := item.body
		f, err := r.NativeFunction(item.name, item.length, false, body)
		if err != nil {
			return err
		}
		if err = r.define(prototype, item.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	if c0weak(kind) {
		return nil
	}
	// Iteration: Set yields values, Map yields [key, value] pairs. The iterator
	// walks the live entry slice, so a deletion during iteration is observed.
	iterator, err := r.NativeFunction("[Symbol.iterator]", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		c, err := r.collectionReceiver(kind, this, "@@iterator")
		if err != nil {
			return LiveValue{}, err
		}
		return r.collectionIterator(c, keyed)
	})
	if err != nil {
		return err
	}
	if _, err = prototype.DefineOwnProperty(LiveIteratorKey(),
		LiveProperty{Value: LiveValue{Object: iterator}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	name := "values"
	if keyed {
		name = "entries"
	}
	return r.define(prototype, name, LiveValue{Object: iterator})
}

func (r *LiveCoreRealm) collectionIterator(c *LiveCollection, keyed bool) (LiveValue, error) {
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.IteratorPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	position := 0
	next, err := r.NativeFunction("next", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
		for position < len(c.entries) {
			entry := c.entries[position]
			position++
			if !entry.present {
				continue
			}
			if !keyed {
				return r.iteratorResult(entry.value, false)
			}
			pair, err := r.newArray(nil)
			if err != nil {
				return LiveValue{}, err
			}
			for i, v := range []LiveValue{entry.key, entry.value} {
				if err = r.createDataProperty(pair.Object, LivePrimitive(String(strconv.Itoa(i))), v); err != nil {
					return LiveValue{}, err
				}
			}
			return r.iteratorResult(pair, false)
		}
		return r.iteratorResult(LivePrimitive(Undefined()), true)
	})
	if err != nil {
		return LiveValue{}, err
	}
	if err = r.define(o, "next", LiveValue{Object: next}); err != nil {
		return LiveValue{}, err
	}
	if _, err = o.DefineOwnProperty(LiveToStringTagKey(),
		LiveProperty{Value: LivePrimitive(String(c.kind + " Iterator")), Configurable: true}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: o}, nil
}
