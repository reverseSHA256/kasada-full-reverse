package vm

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// SnapshotXORKey is the default literal at PC 5466 in j-1.2.522. It is a
// client-side transform constant, not a server token or cryptographic key.
const SnapshotXORKey = "c139db69-c5a0-413e-8b58-90785319bc49"

// TransformPayloadText matches original closure 5418. Its reduce has NO
// initial accumulator: the first UTF-16 code unit remains unchanged, and an
// empty input throws. An empty explicit key supplies NaN to XOR, hence zero.
// Observed in Chrome against original handlers, including supplementary text.
func TransformPayloadText(input, key string) (string, error) {
	units, keys := UTF16Units(input), UTF16Units(key)
	if len(units) == 0 {
		return "", fmt.Errorf("reduce of empty array with no initial value")
	}
	for i := 1; i < len(units); i++ {
		if len(keys) > 0 {
			units[i] ^= keys[i%len(keys)]
		}
	}
	return UTF16String(units), nil
}

// EncodeSerializedPayload applies the observed XOR transform and browser
// btoa's Latin-1 encoding to already serialized text. UTF-8 Base64 is different;
// btoa must reject any transformed code unit above 255.
func EncodeSerializedPayload(serialized, key string) (string, error) {
	s, err := TransformPayloadText(serialized, key)
	if err != nil {
		return "", err
	}
	units := UTF16Units(s)
	b := make([]byte, len(units))
	for i, u := range units {
		if u > 255 {
			return "", fmt.Errorf("btoa code unit %d exceeds Latin-1", i)
		}
		b[i] = byte(u)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// JSONObject retains insertion order, unlike a Go map. JavaScript enumerates
// array-index properties first in numeric order, then the other string keys in
// insertion order. Undefined is omitted in objects and becomes null in arrays.
// Values here are explicit data: getters/toJSON and browser probing remain
// effects of the original program, not inferred behavior of this serializer.
type JSONProperty struct {
	Name  string
	Value any
}
type JSONObject []JSONProperty

func SerializeJSON(value any) (string, error) { return serializeJSON(value, 0, false) }

func serializeJSON(value any, depth int, array bool) (string, error) {
	if depth > 512 {
		return "", fmt.Errorf("JSON nesting limit exceeded")
	}
	switch v := value.(type) {
	case nil:
		return "null", nil
	case Value:
		switch v.Kind {
		case KindUndefined:
			if array {
				return "null", nil
			}
			return "", nil
		case KindNull:
			return "null", nil
		case KindBoolean:
			return strconv.FormatBool(v.Bool), nil
		case KindString:
			return jsonString(v.Str), nil
		case KindNumber:
			return jsonNumber(v.Num), nil
		}
	case string:
		return jsonString(v), nil
	case bool:
		return strconv.FormatBool(v), nil
	case float64:
		return jsonNumber(v), nil
	case float32:
		return jsonNumber(float64(v)), nil
	case int:
		return jsonNumber(float64(v)), nil
	case int64:
		return jsonNumber(float64(v)), nil
	case uint64:
		return jsonNumber(float64(v)), nil
	case []any:
		items := make([]string, len(v))
		for i, x := range v {
			var err error
			items[i], err = serializeJSON(x, depth+1, true)
			if err != nil {
				return "", err
			}
		}
		return "[" + strings.Join(items, ",") + "]", nil
	case JSONObject:
		properties := []JSONProperty{}
		positions := map[string]int{}
		for _, p := range v {
			if i, ok := positions[p.Name]; ok {
				properties[i].Value = p.Value
			} else {
				positions[p.Name] = len(properties)
				properties = append(properties, p)
			}
		}
		index := func(s string) (uint64, bool) {
			n, err := strconv.ParseUint(s, 10, 32)
			return n, err == nil && n < math.MaxUint32 && strconv.FormatUint(n, 10) == s
		}
		sort.SliceStable(properties, func(i, j int) bool {
			a, ai := index(properties[i].Name)
			b, bi := index(properties[j].Name)
			if ai != bi {
				return ai
			}
			return ai && a < b
		})
		items := []string{}
		for _, p := range properties {
			s, err := serializeJSON(p.Value, depth+1, false)
			if err != nil {
				return "", err
			}
			if s != "" {
				items = append(items, jsonString(p.Name)+":"+s)
			}
		}
		return "{" + strings.Join(items, ",") + "}", nil
	}
	return "", fmt.Errorf("unsupported JSON data type %T", value)
}

func jsonNumber(n float64) string {
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return "null"
	}
	if n == 0 {
		return "0"
	}
	return FormatNumber(n)
}

func jsonString(s string) string {
	// quoteUTF16 escapes these separators for executable pseudo-JavaScript;
	// JSON.stringify emits literal U+2028/U+2029. Preserve all other escaping,
	// including unpaired surrogates, without rewriting literal backslash text.
	q := quoteUTF16(s)
	var b strings.Builder
	for i := 0; i < len(q); i++ {
		if q[i] == '\\' && i+1 < len(q) {
			if strings.HasPrefix(q[i:], `\u2028`) {
				b.WriteRune('\u2028')
				i += 5
				continue
			}
			if strings.HasPrefix(q[i:], `\u2029`) {
				b.WriteRune('\u2029')
				i += 5
				continue
			}
			b.WriteByte(q[i])
			i++
			b.WriteByte(q[i])
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

// ReportXORKey is the key of the j-1.2.904 report body sent to
// reporting.cdndex.io/error as {"data":"<base64>"} (live capture 2026-10-19).
const ReportXORKey = "omgtopkek"

// TransformReportText XORs EVERY UTF-16 unit with key[i%len(key)]. Unlike
// closure 5418 of j-1.2.522, the j-1.2.904 report path also transforms unit 0:
// only this variant decodes the live body to valid JSON. XOR is its own inverse.
func TransformReportText(input, key string) string {
	units, keys := UTF16Units(input), UTF16Units(key)
	if len(keys) > 0 {
		for i := range units {
			units[i] ^= keys[i%len(keys)]
		}
	}
	return UTF16String(units)
}

// EncodeReportPayload is btoa(TransformReportText(serialized, key)).
func EncodeReportPayload(serialized, key string) (string, error) {
	units := UTF16Units(TransformReportText(serialized, key))
	b := make([]byte, len(units))
	for i, u := range units {
		if u > 255 {
			return "", fmt.Errorf("btoa code unit %d exceeds Latin-1", i)
		}
		b[i] = byte(u)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// DecodeReportPayload inverts EncodeReportPayload: atob gives Latin-1 units,
// then the same XOR restores the serialized text.
func DecodeReportPayload(data, key string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return "", err
	}
	units := make([]uint16, len(b))
	for i, c := range b {
		units[i] = uint16(c)
	}
	return TransformReportText(UTF16String(units), key), nil
}

// ParseJSONOrdered parses JSON text into the SerializeJSON value model,
// keeping object key order (JSONObject) so a parse/serialize round trip can be
// compared byte for byte with JSON.stringify output.
func ParseJSONOrdered(text string) (any, error) {
	d := json.NewDecoder(strings.NewReader(text))
	v, err := parseJSONOrdered(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

func parseJSONOrdered(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := JSONObject{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				v, err := parseJSONOrdered(d)
				if err != nil {
					return nil, err
				}
				o = append(o, JSONProperty{k.(string), v})
			}
			_, err = d.Token()
			return o, err
		case '[':
			a := []any{}
			for d.More() {
				v, err := parseJSONOrdered(d)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err = d.Token()
			return a, err
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	default:
		return t, nil
	}
}

func EncodePayload(value any, key string) (string, error) {
	s, err := SerializeJSON(value)
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", fmt.Errorf("top-level JSON value is undefined")
	}
	return EncodeSerializedPayload(s, key)
}
