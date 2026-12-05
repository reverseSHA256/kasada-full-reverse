package vm

import (
	"fmt"
	"math"
	"sort"
)

// LiveProperty is a complete ordinary own-property descriptor. Accessor
// distinguishes accessor descriptors from data descriptors even when both
// getter and setter are undefined. DefineOwnProperty accepts complete records;
// an Object.defineProperty builtin must merge omitted fields before using it.
type LiveProperty struct {
	Value, Getter, Setter                        LiveValue
	Accessor, Writable, Enumerable, Configurable bool
}

type livePropertyKey struct {
	text   string
	symbol *LiveSymbol
}

func liveCanonicalKey(key LiveValue) (livePropertyKey, error) {
	if key.Symbol != nil {
		return livePropertyKey{symbol: key.Symbol}, nil
	}
	if key.Object != nil || key.Primitive.Kind != KindString {
		return livePropertyKey{}, fmt.Errorf("ordinary internal key must be string or Symbol")
	}
	return livePropertyKey{text: key.Primitive.Str}, nil
}
func (k livePropertyKey) value() LiveValue {
	if k.symbol != nil {
		return LiveValue{Symbol: k.symbol}
	}
	return LivePrimitive(String(k.text))
}

// LiveReceiverGetter/Setter preserve the receiver while walking a prototype.
// An exotic prototype must implement these boundaries explicitly; forwarding
// a Get to it with a different receiver would silently change accessor behavior.
type LiveReceiverGetter interface {
	GetWithReceiver(key, receiver LiveValue) (LiveValue, error)
}
type LiveReceiverSetter interface {
	SetWithReceiver(key, value, receiver LiveValue) (bool, error)
}
type LiveOwnPropertyObject interface {
	OwnProperty(key LiveValue) (LiveProperty, bool, error)
	DefineOwnProperty(key LiveValue, property LiveProperty) (bool, error)
}

// LiveOrdinaryObject stores descriptor flags and stable prototype/object/key
// identities. It models ordinary objects, not Arrays, Proxies, typed arrays,
// Date/RegExp internal slots, functions or a complete browser realm. Set uses
// non-strict assignment, matching the original generated handler context.
type LiveOrdinaryObject struct {
	Coercion   LiveCoercion
	identity   LiveObject
	prototype  LiveValue
	extensible bool
	// slots holds own properties in insertion order. Most objects are small
	// (pairs, iterator results), and a Go map costs a full 8-slot group of
	// ~1.8 KB on first insert, so index is only built past liveSlotScan.
	slots []livePropertySlot
	index map[livePropertyKey]int
	// dead counts tombstoned slots (indexed objects only); see remove.
	dead int
	// intIndex maps an array-index key to its slot position, for objects the
	// VM uses as variable storage (ownDataSlot). nil until first asked for;
	// dropped whenever slot positions can move.
	intIndex map[uint32]int32
	// elems holds an Array's own elements 0..len-1 while every one of them is
	// a plain data property (writable, enumerable, configurable). Arrays of
	// thousands of numbers (the /tl body bytes, the key material) used to put
	// one string-keyed slot plus one index-map entry per element. While dense
	// is set, slots hold no array-index key; anything a dense run cannot
	// express (a hole, an accessor, other attributes, a middle delete) spills
	// every element to slots once and clears dense. Own-key order is
	// unchanged: OrdinaryOwnKeys lists indices ascending before other keys.
	elems []LiveValue
	dense bool
	// Native class label for V8's internal error rendering. This is host
	// metadata, never a JavaScript property or a user-controlled toStringTag.
	v8DisplayName string
}

func NewLiveOrdinaryObject(prototype LiveValue, coercion LiveCoercion) (*LiveOrdinaryObject, error) {
	if prototype.Object == nil && (prototype.Symbol != nil || prototype.Primitive.Kind != KindNull) {
		return nil, fmt.Errorf("ordinary prototype must be object or null")
	}
	o := &LiveOrdinaryObject{Coercion: coercion, prototype: prototype, extensible: true}
	o.identity = o
	return o, nil
}

func (o *LiveOrdinaryObject) IsExtensible() bool                 { return o.extensible }
func (o *LiveOrdinaryObject) PreventExtensions()                 { o.extensible = false }
func (o *LiveOrdinaryObject) GetPrototypeOf() (LiveValue, error) { return o.prototype, nil }
func (o *LiveOrdinaryObject) OrdinaryPrototype() LiveValue       { return o.prototype }
func (o *LiveOrdinaryObject) SetV8DisplayName(name string)       { o.v8DisplayName = name }
func (o *LiveOrdinaryObject) V8DisplayName() string              { return o.v8DisplayName }

func (o *LiveOrdinaryObject) SetPrototypeOf(prototype LiveValue) (bool, error) {
	if prototype.Object == nil && (prototype.Symbol != nil || prototype.Primitive.Kind != KindNull) {
		return false, o.Coercion.typeError("prototype must be object or null")
	}
	same, err := liveStrictEqual(o.prototype, prototype)
	if err != nil {
		return false, err
	}
	if same {
		return true, nil
	}
	if !o.extensible {
		return false, nil
	}
	current := prototype
	visited := []LiveValue{}
	for current.Object != nil {
		same, err := liveStrictEqual(LiveValue{Object: o.identity}, current)
		if err != nil {
			return false, err
		}
		if same {
			return false, nil
		}
		for _, prior := range visited {
			same, err = liveStrictEqual(prior, current)
			if err != nil {
				return false, err
			}
			if same {
				return false, fmt.Errorf("prototype host already has a cycle")
			}
		}
		visited = append(visited, current)
		// OrdinarySetPrototypeOf stops inspecting when it reaches an exotic
		// [[GetPrototypeOf]] implementation; it must not invoke a Proxy trap.
		ordinary, ok := current.Object.(interface{ OrdinaryPrototype() LiveValue })
		if !ok {
			break
		}
		current = ordinary.OrdinaryPrototype()
	}
	o.prototype = prototype
	return true, nil
}

func (o *LiveOrdinaryObject) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	k, err := liveCanonicalKey(key)
	if err != nil {
		return LiveProperty{}, false, err
	}
	if o.dense && k.symbol == nil {
		if index, ok := liveArrayIndex(k.text); ok {
			if index < uint64(len(o.elems)) {
				return LiveProperty{Value: o.elems[index], Writable: true, Enumerable: true, Configurable: true}, true, nil
			}
			return LiveProperty{}, false, nil
		}
	}
	if i := o.find(k); i >= 0 {
		return o.slots[i].property(), true, nil
	}
	return LiveProperty{}, false, nil
}

// ownSlot finds an own property without building its descriptor. A dense
// element comes back as (nil, value, true); anything else as its slot.
func (o *LiveOrdinaryObject) ownSlot(k livePropertyKey) (*livePropertySlot, LiveValue, bool) {
	if o.dense && k.symbol == nil {
		if index, ok := liveArrayIndex(k.text); ok {
			if index < uint64(len(o.elems)) {
				return nil, o.elems[index], true
			}
			return nil, LiveValue{}, false
		}
	}
	if i := o.find(k); i >= 0 {
		return &o.slots[i], LiveValue{}, true
	}
	return nil, LiveValue{}, false
}

// livePlainData reports a data descriptor a dense element run can hold.
func livePlainData(p LiveProperty) bool {
	return !p.Accessor && p.Writable && p.Enumerable && p.Configurable &&
		liveZeroValue(p.Getter) && liveZeroValue(p.Setter)
}

// spill moves the dense elements into ordinary slots for good.
func (o *LiveOrdinaryObject) spill() {
	elems := o.elems
	o.elems, o.dense = nil, false
	for i, v := range elems {
		o.insert(livePropertyKey{text: FormatNumber(float64(i))},
			LiveProperty{Value: v, Writable: true, Enumerable: true, Configurable: true})
	}
}

// defineDense handles an array-index definition on a dense object. done
// reports that it was fully handled; otherwise the object has spilled (or the
// key needs the ordinary path) and the caller continues with the slots.
func (o *LiveOrdinaryObject) defineDense(index uint64, property LiveProperty) (success, done bool) {
	n := uint64(len(o.elems))
	switch {
	case index < n && livePlainData(property):
		o.elems[index] = property.Value
		return true, true
	case index == n && o.extensible && livePlainData(property):
		o.elems = append(o.elems, property.Value)
		return true, true
	case index >= n && !o.extensible:
		return false, true
	}
	o.spill()
	return false, false
}

func liveSameValue(a, b LiveValue) (bool, error) {
	if a.Object != nil || b.Object != nil || a.Symbol != nil || b.Symbol != nil {
		return liveStrictEqual(a, b)
	}
	return SameValue(a.Primitive, b.Primitive), nil
}

func (o *LiveOrdinaryObject) DefineOwnProperty(key LiveValue, property LiveProperty) (bool, error) {
	k, err := liveCanonicalKey(key)
	if err != nil {
		return false, err
	}
	if property.Accessor {
		for _, method := range []LiveValue{property.Getter, property.Setter} {
			if !liveDefined(method) {
				continue
			}
			if !liveIsCallable(method) {
				return false, o.Coercion.typeError("accessor must be callable or undefined")
			}
		}
	}
	if o.dense && k.symbol == nil {
		if index, ok := liveArrayIndex(k.text); ok {
			if success, done := o.defineDense(index, property); done {
				return success, nil
			}
		}
	}
	slot := o.find(k)
	if slot < 0 {
		if !o.extensible {
			return false, nil
		}
		o.insert(k, property)
		return true, nil
	}
	current := o.slots[slot].property()
	if !current.Configurable {
		if property.Configurable || property.Enumerable != current.Enumerable || property.Accessor != current.Accessor {
			return false, nil
		}
		if current.Accessor {
			getEqual, err := liveSameValue(current.Getter, property.Getter)
			if err != nil {
				return false, err
			}
			setEqual, err := liveSameValue(current.Setter, property.Setter)
			if err != nil {
				return false, err
			}
			if !getEqual || !setEqual {
				return false, nil
			}
		} else if !current.Writable {
			if property.Writable {
				return false, nil
			}
			equal, err := liveSameValue(current.Value, property.Value)
			if err != nil {
				return false, err
			}
			if !equal {
				return false, nil
			}
		}
	}
	o.slots[slot].set(property)
	return true, nil
}

func (o *LiveOrdinaryObject) Get(key LiveValue) (LiveValue, error) {
	// array[i] on a dense array: the element is a plain data property, so the
	// answer is the element itself. Skips number -> key string -> index parse.
	if o.dense && key.Object == nil && key.Symbol == nil && key.Primitive.Kind == KindNumber {
		n := key.Primitive.Num
		if i := int(n); i >= 0 && i < len(o.elems) && float64(i) == n {
			return o.elems[i], nil
		}
	}
	key, err := o.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	return o.GetWithReceiver(key, LiveValue{Object: o.identity})
}
func (o *LiveOrdinaryObject) GetWithReceiver(key, receiver LiveValue) (LiveValue, error) {
	// Same answers as OwnProperty, read straight from the slot: OwnProperty
	// builds a 176-byte descriptor that a Get only needs one field of.
	k, err := liveCanonicalKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	slot, element, exists := o.ownSlot(k)
	if exists {
		if slot == nil {
			return element, nil
		}
		if slot.flags&liveSlotAccessor == 0 {
			return slot.value, nil
		}
		if slot.accessor == nil || !liveDefined(slot.accessor[0]) {
			return LivePrimitive(Undefined()), nil
		}
		return liveInvoke(slot.accessor[0], receiver, nil)
	}
	if o.prototype.Object == nil {
		return LivePrimitive(Undefined()), nil
	}
	parent, ok := o.prototype.Object.(LiveReceiverGetter)
	if !ok {
		return LiveValue{}, fmt.Errorf("prototype requires receiver-preserving Get host")
	}
	return parent.GetWithReceiver(key, receiver)
}

func (o *LiveOrdinaryObject) Has(key LiveValue) (bool, error) {
	key, err := o.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	return o.hasCanonical(key)
}
func (o *LiveOrdinaryObject) hasCanonical(key LiveValue) (bool, error) {
	k, err := liveCanonicalKey(key)
	if err != nil {
		return false, err
	}
	if _, _, exists := o.ownSlot(k); exists {
		return true, nil
	}
	if o.prototype.Object == nil {
		return false, nil
	}
	if ordinary, ok := o.prototype.Object.(*LiveOrdinaryObject); ok {
		return ordinary.hasCanonical(key)
	}
	return o.prototype.Object.Has(key)
}

func (o *LiveOrdinaryObject) Set(key, value LiveValue) error {
	key, err := o.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	// Research hook; nil by default and free when unset. See liveobservewrite.go.
	if liveObserveWrite != nil &&
		key.Object == nil && key.Symbol == nil && key.Primitive.Kind == KindString {
		liveObserveWrite(o.identity, key.Primitive.Str, value)
	}
	_, err = o.SetWithReceiver(key, value, LiveValue{Object: o.identity})
	return err
}

func (o *LiveOrdinaryObject) SetWithReceiver(key, value, receiver LiveValue) (bool, error) {
	// Common case: a plain object assigning its own writable data property.
	// The general path below re-reads the descriptor three more times and
	// rewrites the same flags; the result is this one value store.
	if self, ok := receiver.Object.(*LiveOrdinaryObject); ok && self == o && o.identity == o && !o.dense {
		if k, err := liveCanonicalKey(key); err == nil {
			if i := o.find(k); i >= 0 && o.slots[i].flags&(liveSlotAccessor|liveSlotWritable) == liveSlotWritable {
				o.slots[i].value = value
				return true, nil
			}
		}
	}
	// Same for an element inside an Array's dense run (always writable data).
	if array, ok := receiver.Object.(*LiveArray); ok && o.dense && array.LiveOrdinaryObject == o &&
		key.Symbol == nil && key.Object == nil && key.Primitive.Kind == KindString {
		if index, ok := liveArrayIndex(key.Primitive.Str); ok && index < uint64(len(o.elems)) {
			o.elems[index] = value
			if LiveArrayIndexWriteHook != nil {
				LiveArrayIndexWriteHook(array, index, value)
			}
			return true, nil
		}
	}
	property, exists, err := o.OwnProperty(key)
	if err != nil {
		return false, err
	}
	if !exists {
		if o.prototype.Object != nil {
			parent, ok := o.prototype.Object.(LiveReceiverSetter)
			if !ok {
				return false, fmt.Errorf("prototype requires receiver-preserving Set host")
			}
			return parent.SetWithReceiver(key, value, receiver)
		}
		property = LiveProperty{Writable: true, Enumerable: true, Configurable: true}
	}
	if property.Accessor {
		if !liveDefined(property.Setter) {
			return false, nil
		}
		_, err = liveInvoke(property.Setter, receiver, []LiveValue{value})
		return err == nil, err
	}
	if !property.Writable || receiver.Object == nil {
		return false, nil
	}
	return liveSetDataOnReceiver(key, value, receiver)
}

func liveSetDataOnReceiver(key, value, receiver LiveValue) (bool, error) {
	if receiver.Object == nil {
		return false, nil
	}
	// A plain object receiving a data write: the general path below builds two
	// descriptors and re-validates them to end at this same slot store/insert.
	if o, ok := receiver.Object.(*LiveOrdinaryObject); ok && o.identity == o && !o.dense {
		if k, err := liveCanonicalKey(key); err == nil {
			if i := o.find(k); i >= 0 {
				if o.slots[i].flags&(liveSlotAccessor|liveSlotWritable) != liveSlotWritable {
					return false, nil
				}
				o.slots[i].value = value
				return true, nil
			}
			if !o.extensible {
				return false, nil
			}
			o.insert(k, LiveProperty{Value: value, Writable: true, Enumerable: true, Configurable: true})
			return true, nil
		}
	}
	// An Array receiving a data write at an index key. The VM keeps scope
	// variables in arrays written at scattered indices (~86k such writes a
	// solve), and the general path builds three descriptors per write to end
	// at the same element store / slot insert, hook and length store.
	if array, ok := receiver.Object.(*LiveArray); ok && key.Symbol == nil && key.Object == nil && key.Primitive.Kind == KindString {
		if o := array.LiveOrdinaryObject; o.extensible {
			if index, ok := liveArrayIndex(key.Primitive.Str); ok {
				if li := o.find(livePropertyKey{text: "length"}); li >= 0 && o.slots[li].flags&liveSlotAccessor == 0 {
					old := uint64(o.slots[li].value.Primitive.Num)
					if index < old || o.slots[li].flags&liveSlotWritable != 0 {
						stored := false
						if o.dense {
							switch n := uint64(len(o.elems)); {
							case index < n:
								o.elems[index], stored = value, true
							case index == n:
								o.elems, stored = append(o.elems, value), true
							default:
								o.spill() // a hole: the run cannot hold it
							}
						}
						if !stored {
							k := livePropertyKey{text: key.Primitive.Str}
							if i := o.find(k); i >= 0 {
								if o.slots[i].flags&(liveSlotAccessor|liveSlotWritable) != liveSlotWritable {
									return false, nil
								}
								o.slots[i].value = value
							} else {
								o.insert(k, LiveProperty{Value: value, Writable: true, Enumerable: true, Configurable: true})
							}
						}
						if LiveArrayIndexWriteHook != nil {
							LiveArrayIndexWriteHook(array, index, value)
						}
						if index >= old {
							o.slots[li].value = LivePrimitive(Number(float64(index + 1)))
						}
						return true, nil
					}
				}
			}
		}
	}
	object, ok := receiver.Object.(interface {
		OwnProperty(LiveValue) (LiveProperty, bool, error)
	})
	if !ok {
		return false, fmt.Errorf("receiver requires own-property host")
	}
	own, exists, err := object.OwnProperty(key)
	if err != nil {
		return false, err
	}
	if exists {
		if own.Accessor || !own.Writable {
			return false, nil
		}
	}
	// OrdinarySetWithOwnDescriptor sends only [[Value]] for an existing
	// receiver property. Completing it before an exotic DefineOwnProperty
	// trap changes observable descriptor fields and reentrant behavior.
	update := LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: value}}
	if !exists {
		update.HasWritable, update.HasEnumerable, update.HasConfigurable = true, true, true
		update.Property.Writable, update.Property.Enumerable, update.Property.Configurable = true, true, true
	}
	return liveDefinePropertyUpdate(receiver.Object, key, update)
}

func (o *LiveOrdinaryObject) Delete(key LiveValue) (bool, error) {
	key, err := o.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	k, err := liveCanonicalKey(key)
	if err != nil {
		return false, err
	}
	if o.dense && k.symbol == nil {
		if index, ok := liveArrayIndex(k.text); ok {
			n := uint64(len(o.elems))
			if index >= n {
				return true, nil
			}
			if index == n-1 {
				o.elems[index] = LiveValue{}
				o.elems = o.elems[:index]
				return true, nil
			}
			o.spill()
		}
	}
	slot := o.find(k)
	if slot < 0 {
		return true, nil
	}
	if o.slots[slot].flags&liveSlotConfigurable == 0 {
		return false, nil
	}
	o.remove(slot)
	return true, nil
}

// liveArrayIndex reports whether text is a canonical array index (ES
// CanonicalNumericIndexString below 2^32-1). It runs on every own key of every
// Object.keys/own-keys walk, so it scans by hand: strconv.ParseUint allocated
// a *NumError for each non-numeric key ("length", every name) and FormatUint
// a string for each index (2026-10-29 alloc profile). Equal to
// ParseUint(text,10,32) + n<2^32-1 + FormatUint(n)==text; pinned by
// TestLiveArrayIndexMatchesStrconv.
func liveArrayIndex(text string) (uint64, bool) {
	if len(text) == 0 || len(text) > 10 || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, n < 1<<32-1
}

func (o *LiveOrdinaryObject) OrdinaryOwnKeys() ([]LiveValue, error) {
	indices := []livePropertyKey{}
	strings := []livePropertyKey{}
	symbols := []livePropertyKey{}
	for _, slot := range o.slots {
		if slot.flags&liveSlotDead != 0 {
			continue
		}
		key := slot.key
		if key.symbol != nil {
			symbols = append(symbols, key)
		} else if _, isIndex := liveArrayIndex(key.text); isIndex {
			indices = append(indices, key)
		} else {
			strings = append(strings, key)
		}
	}
	sort.Slice(indices, func(i, j int) bool {
		a, _ := liveArrayIndex(indices[i].text)
		b, _ := liveArrayIndex(indices[j].text)
		return a < b
	})
	keys := make([]LiveValue, 0, len(o.elems)+len(o.slots))
	for i := range o.elems {
		keys = append(keys, LivePrimitive(String(FormatNumber(float64(i)))))
	}
	for _, group := range [][]livePropertyKey{indices, strings, symbols} {
		for _, key := range group {
			keys = append(keys, key.value())
		}
	}
	return keys, nil
}
func (o *LiveOrdinaryObject) OrdinaryOwnEnumerable(key LiveValue) (exists, enumerable bool, err error) {
	d, exists, err := o.OwnProperty(key)
	return exists, d.Enumerable, err
}

// livePropertySlot stores a LiveProperty compactly: data properties (nearly
// all of them) skip the two accessor LiveValues, ~104 B a slot, not ~224.
type livePropertySlot struct {
	key      livePropertyKey
	value    LiveValue
	accessor *[2]LiveValue
	flags    uint8
	// index is the key as an array index when flags has liveSlotIndexed: set
	// once at insert, so a lookup by number compares integers.
	index uint32
}

const (
	liveSlotAccessor uint8 = 1 << iota
	liveSlotWritable
	liveSlotEnumerable
	liveSlotConfigurable
	// liveSlotIndexed: the key is an array index and slot.index holds it.
	liveSlotIndexed
	// liveSlotDead marks a removed slot of an indexed object; it holds no key.
	liveSlotDead
)

func (s *livePropertySlot) set(p LiveProperty) {
	s.value, s.accessor, s.flags = p.Value, nil, s.flags&liveSlotIndexed
	if p.Accessor {
		s.flags |= liveSlotAccessor
	}
	if p.Writable {
		s.flags |= liveSlotWritable
	}
	if p.Enumerable {
		s.flags |= liveSlotEnumerable
	}
	if p.Configurable {
		s.flags |= liveSlotConfigurable
	}
	if !liveZeroValue(p.Getter) || !liveZeroValue(p.Setter) {
		s.accessor = &[2]LiveValue{p.Getter, p.Setter}
	}
}

// liveZeroValue avoids == on the LiveObject interface (could panic).
func liveZeroValue(v LiveValue) bool {
	return v.Object == nil && v.Symbol == nil && v.Primitive.Kind == 0 && v.Primitive.Num == 0 &&
		!math.Signbit(v.Primitive.Num) && v.Primitive.Str == "" && !v.Primitive.Bool
}

func (s *livePropertySlot) property() LiveProperty {
	p := LiveProperty{Value: s.value, Accessor: s.flags&liveSlotAccessor != 0,
		Writable: s.flags&liveSlotWritable != 0, Enumerable: s.flags&liveSlotEnumerable != 0,
		Configurable: s.flags&liveSlotConfigurable != 0}
	if s.accessor != nil {
		p.Getter, p.Setter = s.accessor[0], s.accessor[1]
	}
	return p
}

// liveSlotScan is the size up to which own properties are found by a linear
// scan; past it a key -> slot index map is kept beside the slots.
const liveSlotScan = 8

// liveSlotFirstCap sizes an object's first slot allocation.
const liveSlotFirstCap = 3

func (o *LiveOrdinaryObject) find(k livePropertyKey) int {
	if o.index != nil {
		if i, ok := o.index[k]; ok {
			return i
		}
		return -1
	}
	for i := range o.slots {
		if o.slots[i].key == k {
			return i
		}
	}
	return -1
}

// Reserve sizes the object for n own properties up front. A caller that is
// about to define a known, large set (a CSSStyleDeclaration has 741) saves
// the slice doublings and the index map's regrowth; behaviour is unchanged.
func (o *LiveOrdinaryObject) Reserve(n int) {
	if n <= cap(o.slots) {
		return
	}
	slots := make([]livePropertySlot, len(o.slots), n)
	copy(slots, o.slots)
	o.slots = slots
	if n > liveSlotScan && o.index == nil {
		o.index = make(map[livePropertyKey]int, n)
		for i, slot := range o.slots {
			if slot.flags&liveSlotDead == 0 {
				o.index[slot.key] = i
			}
		}
	}
}

func (o *LiveOrdinaryObject) insert(k livePropertyKey, property LiveProperty) {
	if o.slots == nil {
		o.slots = make([]livePropertySlot, 0, liveSlotFirstCap)
	}
	slot := livePropertySlot{key: k}
	if k.symbol == nil && len(k.text) > 0 && k.text[0] >= '0' && k.text[0] <= '9' {
		if index, ok := liveArrayIndex(k.text); ok {
			slot.index, slot.flags = uint32(index), liveSlotIndexed
			if o.intIndex != nil {
				o.intIndex[uint32(index)] = int32(len(o.slots))
			}
		}
	}
	o.slots = append(o.slots, slot)
	o.slots[len(o.slots)-1].set(property)
	if o.index != nil {
		o.index[k] = len(o.slots) - 1
	} else if len(o.slots) > liveSlotScan {
		o.index = make(map[livePropertyKey]int, 2*len(o.slots))
		for i, slot := range o.slots {
			o.index[slot.key] = i
		}
	}
}

func (o *LiveOrdinaryObject) remove(slot int) {
	o.intIndex = nil // positions move or die; rebuilt on next use
	if o.index == nil {
		o.slots = append(o.slots[:slot], o.slots[slot+1:]...)
		return
	}
	// An indexed object tombstones the slot: shifting would renumber every
	// later index (O(n) map writes per delete, O(n^2) for a reorder pass).
	delete(o.index, o.slots[slot].key)
	o.slots[slot] = livePropertySlot{flags: liveSlotDead}
	o.dead++
	if o.dead > len(o.slots)/2 {
		live := o.slots[:0]
		for _, s := range o.slots {
			if s.flags&liveSlotDead == 0 {
				live = append(live, s)
			}
		}
		clear(o.slots[len(live):])
		o.slots, o.dead = live, 0
		clear(o.index)
		for i, s := range o.slots {
			o.index[s.key] = i
		}
	}
}

// ownDataSlot returns the slot of the own DATA property whose key is the
// array index n, or nil. It answers only the plain case: n a non-negative
// integer below 2^32-1, the object not holding dense elements, and the
// property a data property. Anything else returns nil and the caller takes
// the ordinary path (key string, own lookup, prototype chain), so the result
// is never different from that path, only cheaper.
//
// This exists for scope storage: every VM variable read and write names its
// slot by number, and the ordinary path turned that number into text and
// hashed it (CLAUDE.md §10 step 1).
func (o *LiveOrdinaryObject) ownDataSlot(n float64) *livePropertySlot {
	if o.dense || !(n >= 0 && n < 4294967295) {
		return nil
	}
	index := uint32(n)
	if float64(index) != n {
		return nil
	}
	var slot *livePropertySlot
	if o.index == nil {
		// Small object (a scope's storage usually is): scan, integers only,
		// no map and no allocation.
		for i := range o.slots {
			if candidate := &o.slots[i]; candidate.flags&liveSlotIndexed != 0 && candidate.index == index {
				slot = candidate
				break
			}
		}
		if slot == nil {
			return nil
		}
	} else {
		if o.intIndex == nil {
			o.intIndex = make(map[uint32]int32, len(o.slots)+8)
			for i := range o.slots {
				if candidate := &o.slots[i]; candidate.flags&(liveSlotIndexed|liveSlotDead) == liveSlotIndexed {
					o.intIndex[candidate.index] = int32(i)
				}
			}
		}
		position, ok := o.intIndex[index]
		if !ok {
			return nil
		}
		slot = &o.slots[position]
	}
	if slot.flags&(liveSlotAccessor|liveSlotDead) != 0 {
		return nil
	}
	return slot
}

// liveScopeSlot is ownDataSlot for a scope's storage object and a key as the
// VM read it. nil means "use the ordinary path".
func liveScopeSlot(storage LiveObject, key LiveValue) *livePropertySlot {
	if key.Object != nil || key.Symbol != nil || key.Primitive.Kind != KindNumber {
		return nil
	}
	switch object := storage.(type) {
	case *LiveArray:
		return object.LiveOrdinaryObject.ownDataSlot(key.Primitive.Num)
	case *LiveOrdinaryObject:
		return object.ownDataSlot(key.Primitive.Num)
	}
	return nil
}
