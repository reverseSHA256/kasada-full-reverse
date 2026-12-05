package vm

import (
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// TextEncoder keeps UTF-16 input and USVString replacement distinct from the
// historical cipher encoding. encodeInto never writes a partial UTF-8 sequence.
// Algorithm reference: https://encoding.spec.whatwg.org/#interface-textencoder
type LiveTextEncoder struct{ *LiveOrdinaryObject }

var liveNodeInspectSymbol = NewLiveSymbol("nodejs.util.inspect.custom")

func liveEncoderScalar(units []uint16, index int) (rune, int) {
	u := units[index]
	if u >= 0xd800 && u <= 0xdbff && index+1 < len(units) && units[index+1] >= 0xdc00 && units[index+1] <= 0xdfff {
		return utf16.DecodeRune(rune(u), rune(units[index+1])), 2
	}
	if u >= 0xd800 && u <= 0xdfff {
		return utf8.RuneError, 1
	}
	return rune(u), 1
}

func (r *LiveCoreRealm) textEncoderEncode(receiver LiveValue, args []LiveValue, into bool) (LiveValue, error) {
	if _, ok := receiver.Object.(*LiveTextEncoder); !ok {
		return LiveValue{}, r.Coercion.typeError("TextEncoder receiver lacks encoding slots")
	}
	var text string
	var err error
	if into {
		if r.NodeTextEncoderProfile {
			v := liveArgument(args, 0)
			if v.Object != nil || v.Symbol != nil || v.Primitive.Kind != KindString {
				return LiveValue{}, r.Coercion.typeError("Node TextEncoder.encodeInto source must be a string")
			}
			text = v.Primitive.Str
		} else {
			if len(args) < 2 {
				return LiveValue{}, r.Coercion.typeError("TextEncoder.encodeInto requires source and destination")
			}
			text, err = r.Coercion.ToString(args[0])
			if err != nil {
				return LiveValue{}, err
			}
		}
	} else if v := liveArgument(args, 0); liveDefined(v) {
		text, err = r.Coercion.ToString(v)
		if err != nil {
			return LiveValue{}, err
		}
	}
	units := UTF16Units(text)
	if !into {
		out := []byte{}
		for index := 0; index < len(units); {
			scalar, width := liveEncoderScalar(units, index)
			out = utf8.AppendRune(out, scalar)
			index += width
			if len(out) > liveArgumentLimit(r.ArgumentLimit) {
				return LiveValue{}, fmt.Errorf("TextEncoder output exceeds configured byte limit")
			}
		}
		buffer, err := r.newBuffer(len(out))
		if err != nil {
			return LiveValue{}, err
		}
		copy(buffer.data, out)
		view, err := r.newUint8View(buffer, 0, len(out))
		return LiveValue{Object: view}, err
	}
	destination, ok := liveArgument(args, 1).Object.(*LiveUint8Array)
	if !ok {
		return LiveValue{}, r.Coercion.typeError("TextEncoder.encodeInto destination must have Uint8Array slots")
	}
	read, written := 0, 0
	var scratch [utf8.UTFMax]byte
	for read < len(units) {
		scalar, width := liveEncoderScalar(units, read)
		encoded := utf8.AppendRune(scratch[:0], scalar)
		if len(encoded) > destination.length-written {
			break
		}
		copy(destination.bytes()[written:], encoded)
		read += width
		written += len(encoded)
	}
	result, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	for _, field := range []struct {
		name  string
		value int
	}{{"read", read}, {"written", written}} {
		if _, err = result.DefineOwnProperty(LivePrimitive(String(field.name)), LiveProperty{Value: LivePrimitive(Number(float64(field.value))), Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: result}, nil
}

// UseNodeTextEncoderProfile enables the independently observed Node host gate
// and its extra inspection property. It does not claim browser WebIDL parity.
func (r *LiveCoreRealm) UseNodeTextEncoderProfile() error {
	if r.NodeTextEncoderProfile {
		return nil
	}
	inspect, err := r.NativeFunction("[nodejs.util.inspect.custom]", 2, false, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, fmt.Errorf("Node util.inspect TextEncoder formatting is not implemented")
	})
	if err != nil {
		return err
	}
	if _, err = r.TextEncoderPrototype.Delete(LiveToStringTagKey()); err != nil {
		return err
	}
	if _, err = r.TextEncoderPrototype.DefineOwnProperty(LiveValue{Symbol: liveNodeInspectSymbol}, LiveProperty{Value: LiveValue{Object: inspect}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	if _, err = r.TextEncoderPrototype.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("TextEncoder")), Configurable: true}); err != nil {
		return err
	}
	r.NodeTextEncoderProfile = true
	return nil
}

func (r *LiveCoreRealm) installTextEncoder() error {
	var err error
	r.TextEncoderPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.TextEncoder, err = r.NativeFunction("TextEncoder", 0, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, r.Coercion.typeError("TextEncoder requires new")
	})
	if err != nil {
		return err
	}
	r.TextEncoder.construct = func([]LiveValue) (LiveValue, error) {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.TextEncoderPrototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		encoder := &LiveTextEncoder{o}
		o.identity = encoder
		return LiveValue{Object: encoder}, nil
	}
	if _, err = r.TextEncoder.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: r.TextEncoderPrototype}}); err != nil {
		return err
	}
	if err = r.define(r.TextEncoderPrototype, "constructor", LiveValue{Object: r.TextEncoder}); err != nil {
		return err
	}
	encoding, err := r.NativeFunction("get encoding", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if _, ok := this.Object.(*LiveTextEncoder); !ok {
			return LiveValue{}, r.Coercion.typeError("TextEncoder encoding receiver")
		}
		return LivePrimitive(String("utf-8")), nil
	})
	if err != nil {
		return err
	}
	if _, err = r.TextEncoderPrototype.DefineOwnProperty(LivePrimitive(String("encoding")), LiveProperty{Accessor: true, Getter: LiveValue{Object: encoding}, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	for _, name := range []string{"encode", "encodeInto"} {
		length := 0.0
		if name == "encodeInto" {
			length = 2
		}
		method, err := r.NativeFunction(name, length, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			return r.textEncoderEncode(this, args, name == "encodeInto")
		})
		if err != nil {
			return err
		}
		if _, err = r.TextEncoderPrototype.DefineOwnProperty(LivePrimitive(String(name)), LiveProperty{Value: LiveValue{Object: method}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	}
	if _, err = r.TextEncoderPrototype.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("TextEncoder")), Configurable: true}); err != nil {
		return err
	}
	return r.define(r.Global, "TextEncoder", LiveValue{Object: r.TextEncoder})
}
