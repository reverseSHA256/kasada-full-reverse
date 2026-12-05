package vm

import (
	"fmt"
	"math"
	"reflect"
)

// Map keys use SameValueZero: all NaNs share a key and both zero signs share a
// key, while string/number keys and distinct object/symbol handles stay distinct.
type liveMapKey struct {
	kind    uint8
	bits    uint64
	text    string
	boolean bool
	object  LiveObject
	symbol  *LiveSymbol
}

func liveMapKeyOf(value LiveValue) (liveMapKey, error) {
	if value.Object != nil {
		if !reflect.TypeOf(value.Object).Comparable() {
			return liveMapKey{}, fmt.Errorf("map object key requires a stable comparable identity")
		}
		return liveMapKey{kind: 7, object: value.Object}, nil
	}
	if value.Symbol != nil {
		return liveMapKey{kind: 6, symbol: value.Symbol}, nil
	}
	key := liveMapKey{kind: uint8(value.Primitive.Kind)}
	switch value.Primitive.Kind {
	case KindNumber:
		n := value.Primitive.Num
		if math.IsNaN(n) {
			key.bits = 0x7ff8000000000000
		} else if n != 0 {
			key.bits = math.Float64bits(n)
		}
	case KindString:
		key.text = value.Primitive.Str
	case KindBoolean:
		key.boolean = value.Primitive.Bool
	}
	return key, nil
}
