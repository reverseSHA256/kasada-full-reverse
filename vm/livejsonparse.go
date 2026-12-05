package vm

import (
	"fmt"
	"math"
	"strconv"
)

// Parse records retain original tokens for the observed source-context
// reviver profile. Mutable revived values never replace these parse records.
type liveJSONParseRecord struct {
	value    LiveValue
	source   string
	children map[string]*liveJSONParseRecord
}
type liveJSONParser struct {
	realm        *LiveCoreRealm
	units        []uint16
	index, nodes int
}

func (p *liveJSONParser) syntax() error { return p.realm.Coercion.syntaxError("invalid JSON text") }
func (p *liveJSONParser) space() {
	for p.index < len(p.units) {
		switch p.units[p.index] {
		case ' ', '\t', '\n', '\r':
			p.index++
		default:
			return
		}
	}
}
func (p *liveJSONParser) take(u uint16) bool {
	if p.index < len(p.units) && p.units[p.index] == u {
		p.index++
		return true
	}
	return false
}
func (p *liveJSONParser) literal(text string) bool {
	if p.index+len(text) > len(p.units) {
		return false
	}
	for i, b := range []byte(text) {
		if p.units[p.index+i] != uint16(b) {
			return false
		}
	}
	p.index += len(text)
	return true
}
func (p *liveJSONParser) string() (string, error) {
	if !p.take('"') {
		return "", p.syntax()
	}
	out := []uint16{}
	for p.index < len(p.units) {
		u := p.units[p.index]
		p.index++
		if u == '"' {
			return UTF16String(out), nil
		}
		if u < 0x20 {
			return "", p.syntax()
		}
		if u != '\\' {
			out = append(out, u)
			continue
		}
		if p.index >= len(p.units) {
			return "", p.syntax()
		}
		u = p.units[p.index]
		p.index++
		switch u {
		case '"', '\\', '/':
			out = append(out, u)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if p.index+4 > len(p.units) {
				return "", p.syntax()
			}
			var value uint16
			for i := 0; i < 4; i++ {
				c := p.units[p.index+i]
				var d uint16
				switch {
				case c >= '0' && c <= '9':
					d = c - '0'
				case c >= 'a' && c <= 'f':
					d = c - 'a' + 10
				case c >= 'A' && c <= 'F':
					d = c - 'A' + 10
				default:
					return "", p.syntax()
				}
				value = value*16 + d
			}
			p.index += 4
			out = append(out, value)
		default:
			return "", p.syntax()
		}
	}
	return "", p.syntax()
}
func (p *liveJSONParser) number() (LiveValue, error) {
	start := p.index
	p.take('-')
	if p.index >= len(p.units) {
		return LiveValue{}, p.syntax()
	}
	if p.units[p.index] == '0' {
		p.index++
	} else {
		if p.units[p.index] < '1' || p.units[p.index] > '9' {
			return LiveValue{}, p.syntax()
		}
		for p.index < len(p.units) && p.units[p.index] >= '0' && p.units[p.index] <= '9' {
			p.index++
		}
	}
	if p.take('.') {
		digits := p.index
		for p.index < len(p.units) && p.units[p.index] >= '0' && p.units[p.index] <= '9' {
			p.index++
		}
		if digits == p.index {
			return LiveValue{}, p.syntax()
		}
	}
	if p.index < len(p.units) && (p.units[p.index] == 'e' || p.units[p.index] == 'E') {
		p.index++
		if !p.take('+') {
			p.take('-')
		}
		digits := p.index
		for p.index < len(p.units) && p.units[p.index] >= '0' && p.units[p.index] <= '9' {
			p.index++
		}
		if digits == p.index {
			return LiveValue{}, p.syntax()
		}
	}
	n, err := strconv.ParseFloat(UTF16String(p.units[start:p.index]), 64)
	if err != nil && !math.IsInf(n, 0) && n != 0 {
		return LiveValue{}, fmt.Errorf("validated JSON number conversion: %w", err)
	}
	return LivePrimitive(Number(n)), nil
}
func (p *liveJSONParser) value(depth int) (*liveJSONParseRecord, error) {
	p.nodes++
	if p.nodes > liveArgumentLimit(p.realm.ArgumentLimit) || depth > 1000 {
		return nil, fmt.Errorf("JSON.parse exceeds configured resource limit")
	}
	p.space()
	start := p.index
	if start >= len(p.units) {
		return nil, p.syntax()
	}
	node := &liveJSONParseRecord{children: map[string]*liveJSONParseRecord{}}
	var err error
	switch p.units[p.index] {
	case '"':
		var s string
		s, err = p.string()
		node.value = LivePrimitive(String(s))
	case 'n':
		if !p.literal("null") {
			return nil, p.syntax()
		}
		node.value = LivePrimitive(Null())
	case 't':
		if !p.literal("true") {
			return nil, p.syntax()
		}
		node.value = LivePrimitive(Bool(true))
	case 'f':
		if !p.literal("false") {
			return nil, p.syntax()
		}
		node.value = LivePrimitive(Bool(false))
	case '[':
		p.index++
		node.value, err = p.realm.newArray(nil)
		if err != nil {
			return nil, err
		}
		p.space()
		if p.take(']') {
			break
		}
		for i := 0; ; i++ {
			child, e := p.value(depth + 1)
			if e != nil {
				return nil, e
			}
			key := strconv.Itoa(i)
			node.children[key] = child
			if err = p.realm.createDataProperty(node.value.Object, LivePrimitive(String(key)), child.value); err != nil {
				return nil, err
			}
			p.space()
			if p.take(']') {
				break
			}
			if !p.take(',') {
				return nil, p.syntax()
			}
		}
	case '{':
		p.index++
		o, e := NewLiveOrdinaryObject(LiveValue{Object: p.realm.ObjectPrototype}, p.realm.Coercion)
		if e != nil {
			return nil, e
		}
		node.value = LiveValue{Object: o}
		p.space()
		if p.take('}') {
			break
		}
		for {
			p.space()
			key, e := p.string()
			if e != nil {
				return nil, e
			}
			p.space()
			if !p.take(':') {
				return nil, p.syntax()
			}
			child, e := p.value(depth + 1)
			if e != nil {
				return nil, e
			}
			node.children[key] = child
			if err = p.realm.createDataProperty(o, LivePrimitive(String(key)), child.value); err != nil {
				return nil, err
			}
			p.space()
			if p.take('}') {
				break
			}
			if !p.take(',') {
				return nil, p.syntax()
			}
		}
	default:
		node.value, err = p.number()
	}
	if err != nil {
		return nil, err
	}
	node.source = UTF16String(p.units[start:p.index])
	return node, nil
}

func (r *LiveCoreRealm) enumerableStringKeys(object LiveObject) ([]LiveValue, error) {
	enumerable, ok := object.(LiveOrdinaryEnumerable)
	if !ok {
		return nil, fmt.Errorf("JSON requires own-key enumeration host")
	}
	keys, err := enumerable.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	result := []LiveValue{}
	for _, key := range keys {
		if key.Symbol != nil {
			continue
		}
		_, visible, err := enumerable.OrdinaryOwnEnumerable(key)
		if err != nil {
			return nil, err
		}
		if visible {
			result = append(result, key)
		}
	}
	return result, nil
}

func (r *LiveCoreRealm) jsonReviverWrite(object LiveObject, key, value LiveValue) error {
	if !liveDefined(value) {
		deletable, ok := object.(LiveDeletable)
		if !ok {
			return fmt.Errorf("JSON reviver deletion requires object host")
		}
		_, err := deletable.Delete(key)
		return err
	}
	property := LiveProperty{Value: value, Writable: true, Enumerable: true, Configurable: true}
	if owner, ok := object.(LiveOwnPropertyObject); ok {
		_, err := owner.DefineOwnProperty(key, property)
		return err
	}
	return fmt.Errorf("JSON reviver definition requires property host")
}

func (r *LiveCoreRealm) internalizeJSON(holder LiveObject, key LiveValue, record *liveJSONParseRecord, reviver LiveValue, depth int) (LiveValue, error) {
	if depth > 1000 {
		return LiveValue{}, fmt.Errorf("JSON reviver exceeds configured depth limit")
	}
	value, err := holder.Get(key)
	if err != nil {
		return LiveValue{}, err
	}
	if record != nil {
		same, e := liveSameValue(value, record.value)
		if e != nil {
			return LiveValue{}, e
		}
		if !same {
			record = nil
		}
	}
	if value.Object != nil {
		keys := []LiveValue{}
		if _, array := value.Object.(*LiveArray); array {
			length, err := r.lengthOf(value.Object)
			if err != nil {
				return LiveValue{}, err
			}
			if length > float64(liveArgumentLimit(r.ArgumentLimit)) {
				return LiveValue{}, fmt.Errorf("JSON reviver exceeds configured element limit")
			}
			for i := 0; i < int(length); i++ {
				keys = append(keys, LivePrimitive(String(strconv.Itoa(i))))
			}
		} else {
			keys, err = r.enumerableStringKeys(value.Object)
			if err != nil {
				return LiveValue{}, err
			}
		}
		for _, name := range keys {
			var child *liveJSONParseRecord
			if record != nil {
				child = record.children[name.Primitive.Str]
			}
			element, err := r.internalizeJSON(value.Object, name, child, reviver, depth+1)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.jsonReviverWrite(value.Object, name, element); err != nil {
				return LiveValue{}, err
			}
		}
	}
	context, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	if record != nil && value.Object == nil && value.Symbol == nil {
		if err = r.createDataProperty(context, LivePrimitive(String("source")), LivePrimitive(String(record.source))); err != nil {
			return LiveValue{}, err
		}
	}
	return liveInvoke(reviver, LiveValue{Object: holder}, []LiveValue{key, value, {Object: context}})
}

func (r *LiveCoreRealm) jsonParse(_ LiveValue, args []LiveValue) (LiveValue, error) {
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	parser := liveJSONParser{realm: r, units: UTF16Units(text)}
	node, err := parser.value(0)
	if err != nil {
		return LiveValue{}, err
	}
	parser.space()
	if parser.index != len(parser.units) {
		return LiveValue{}, parser.syntax()
	}
	reviver := liveArgument(args, 1)
	if !liveIsCallable(reviver) {
		return node.value, nil
	}
	holder, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	key := LivePrimitive(String(""))
	if err = r.createDataProperty(holder, key, node.value); err != nil {
		return LiveValue{}, err
	}
	return r.internalizeJSON(holder, key, node, reviver, 0)
}
