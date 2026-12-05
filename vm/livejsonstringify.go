package vm

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type liveJSONWriter struct {
	realm        *LiveCoreRealm
	replacer     LiveValue
	propertyList []string
	gap, indent  string
	stack        map[liveMapKey]bool
	nodes        int
}

// LiveJSONStringifyHook, when set (research only), sees each stringify input.
var LiveJSONStringifyHook func(value LiveValue)

func (r *LiveCoreRealm) jsonStringify(_ LiveValue, args []LiveValue) (LiveValue, error) {
	if LiveJSONStringifyHook != nil {
		LiveJSONStringifyHook(liveArgument(args, 0))
	}
	w := liveJSONWriter{realm: r, stack: map[liveMapKey]bool{}}
	replacer := liveArgument(args, 1)
	if liveIsCallable(replacer) {
		w.replacer = replacer
	} else if _, array := replacer.Object.(*LiveArray); array {
		w.propertyList = []string{}
		seen := map[string]bool{}
		length, err := r.lengthOf(replacer.Object)
		if err != nil {
			return LiveValue{}, err
		}
		if length > float64(liveArgumentLimit(r.ArgumentLimit)) {
			return LiveValue{}, fmt.Errorf("JSON replacer exceeds configured element limit")
		}
		for i := 0; i < int(length); i++ {
			v, err := replacer.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
			if err != nil {
				return LiveValue{}, err
			}
			include := v.Object == nil && v.Symbol == nil && (v.Primitive.Kind == KindString || v.Primitive.Kind == KindNumber)
			if box, ok := v.Object.(*LiveBox); ok {
				include = box.value.Symbol == nil && (box.value.Primitive.Kind == KindString || box.value.Primitive.Kind == KindNumber)
			}
			if include {
				key, err := r.Coercion.ToString(v)
				if err != nil {
					return LiveValue{}, err
				}
				if !seen[key] {
					seen[key] = true
					w.propertyList = append(w.propertyList, key)
				}
			}
		}
	}
	space := liveArgument(args, 2)
	if box, ok := space.Object.(*LiveBox); ok && box.value.Symbol == nil {
		switch box.value.Primitive.Kind {
		case KindNumber:
			n, err := r.Coercion.ToNumber(space)
			if err != nil {
				return LiveValue{}, err
			}
			space = LivePrimitive(Number(n))
		case KindString:
			s, err := r.Coercion.ToString(space)
			if err != nil {
				return LiveValue{}, err
			}
			space = LivePrimitive(String(s))
		}
	}
	if space.Object == nil && space.Symbol == nil {
		switch space.Primitive.Kind {
		case KindNumber:
			n := space.Primitive.Num
			if math.IsNaN(n) || n < 0 {
				n = 0
			}
			n = math.Min(math.Trunc(n), 10)
			w.gap = strings.Repeat(" ", int(n))
		case KindString:
			units := UTF16Units(space.Primitive.Str)
			if len(units) > 10 {
				units = units[:10]
			}
			w.gap = UTF16String(units)
		}
	}
	holder, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	key := LivePrimitive(String(""))
	if err = r.createDataProperty(holder, key, liveArgument(args, 0)); err != nil {
		return LiveValue{}, err
	}
	text, present, err := w.property(holder, key)
	if err != nil {
		return LiveValue{}, err
	}
	if !present {
		return LivePrimitive(Undefined()), nil
	}
	return LivePrimitive(String(text)), nil
}

func (w *liveJSONWriter) property(holder LiveObject, key LiveValue) (string, bool, error) {
	w.nodes++
	if w.nodes > liveArgumentLimit(w.realm.ArgumentLimit) || len(w.stack) > 1000 {
		return "", false, fmt.Errorf("JSON.stringify exceeds configured resource limit")
	}
	value, err := holder.Get(key)
	if err != nil {
		return "", false, err
	}
	if value.Object != nil {
		method, err := value.Object.Get(LivePrimitive(String("toJSON")))
		if err != nil {
			return "", false, err
		}
		if liveIsCallable(method) {
			value, err = liveInvoke(method, value, []LiveValue{key})
			if err != nil {
				return "", false, err
			}
		}
	}
	if liveIsCallable(w.replacer) {
		value, err = liveInvoke(w.replacer, LiveValue{Object: holder}, []LiveValue{key, value})
		if err != nil {
			return "", false, err
		}
	}
	if box, ok := value.Object.(*LiveBox); ok && box.value.Symbol == nil {
		switch box.value.Primitive.Kind {
		case KindNumber:
			n, err := w.realm.Coercion.ToNumber(value)
			if err != nil {
				return "", false, err
			}
			value = LivePrimitive(Number(n))
		case KindString:
			s, err := w.realm.Coercion.ToString(value)
			if err != nil {
				return "", false, err
			}
			value = LivePrimitive(String(s))
		case KindBoolean:
			value = box.value
		}
	}
	if value.Symbol != nil {
		return "", false, nil
	}
	if value.Object == nil {
		switch value.Primitive.Kind {
		case KindNull:
			return "null", true, nil
		case KindBoolean:
			if value.Primitive.Bool {
				return "true", true, nil
			}
			return "false", true, nil
		case KindString:
			return quoteUTF16Lines(value.Primitive.Str, false), true, nil
		case KindNumber:
			if math.IsNaN(value.Primitive.Num) || math.IsInf(value.Primitive.Num, 0) {
				return "null", true, nil
			}
			return FormatNumber(value.Primitive.Num), true, nil
		case KindUndefined:
			return "", false, nil
		}
		return "", false, fmt.Errorf("JSON.stringify primitive kind is unsupported")
	}
	if liveIsCallable(value) {
		return "", false, nil
	}
	identity, err := liveMapKeyOf(value)
	if err != nil {
		return "", false, err
	}
	if w.stack[identity] {
		return "", false, w.realm.Coercion.typeError("cyclic value cannot be serialized")
	}
	w.stack[identity] = true
	defer delete(w.stack, identity)
	stepback := w.indent
	w.indent += w.gap
	defer func() { w.indent = stepback }()
	if _, array := value.Object.(*LiveArray); array {
		return w.array(value.Object, stepback)
	}
	return w.object(value.Object, stepback)
}
func (w *liveJSONWriter) array(object LiveObject, stepback string) (string, bool, error) {
	length, err := w.realm.lengthOf(object)
	if err != nil {
		return "", false, err
	}
	if length > float64(liveArgumentLimit(w.realm.ArgumentLimit)) {
		return "", false, fmt.Errorf("JSON array exceeds configured element limit")
	}
	parts := []string{}
	for i := 0; i < int(length); i++ {
		text, present, err := w.property(object, LivePrimitive(String(strconv.Itoa(i))))
		if err != nil {
			return "", false, err
		}
		if !present {
			text = "null"
		}
		parts = append(parts, text)
	}
	if len(parts) == 0 {
		return "[]", true, nil
	}
	if w.gap == "" {
		return "[" + strings.Join(parts, ",") + "]", true, nil
	}
	return "[\n" + w.indent + strings.Join(parts, ",\n"+w.indent) + "\n" + stepback + "]", true, nil
}
func (w *liveJSONWriter) object(object LiveObject, stepback string) (string, bool, error) {
	keys := []LiveValue{}
	if w.propertyList != nil {
		for _, key := range w.propertyList {
			keys = append(keys, LivePrimitive(String(key)))
		}
	} else {
		var err error
		keys, err = w.realm.enumerableStringKeys(object)
		if err != nil {
			return "", false, err
		}
	}
	parts := []string{}
	for _, key := range keys {
		text, present, err := w.property(object, key)
		if err != nil {
			return "", false, err
		}
		if present {
			member := quoteUTF16Lines(key.Primitive.Str, false) + ":"
			if w.gap != "" {
				member += " "
			}
			parts = append(parts, member+text)
		}
	}
	if len(parts) == 0 {
		return "{}", true, nil
	}
	if w.gap == "" {
		return "{" + strings.Join(parts, ",") + "}", true, nil
	}
	return "{\n" + w.indent + strings.Join(parts, ",\n"+w.indent) + "\n" + stepback + "}", true, nil
}

func (r *LiveCoreRealm) installJSON() error {
	var err error
	r.JSON, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	for _, spec := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{{"parse", 2, r.jsonParse}, {"stringify", 3, r.jsonStringify}} {
		method, err := r.NativeFunction(spec.name, spec.length, false, spec.body)
		if err != nil {
			return err
		}
		if err = r.define(r.JSON, spec.name, LiveValue{Object: method}); err != nil {
			return err
		}
	}
	if _, err = r.JSON.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("JSON")), Configurable: true}); err != nil {
		return err
	}
	return r.define(r.Global, "JSON", LiveValue{Object: r.JSON})
}
