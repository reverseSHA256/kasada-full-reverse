package vm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// UTF16String encodes JavaScript code units as WTF-8. Paired surrogates use
// ordinary UTF-8; an isolated surrogate uses its three-byte WTF-8 encoding.
// Go strings can hold these bytes even though they are not valid UTF-8.
func UTF16String(units []uint16) string {
	// One ASCII unit (charAt, fromCharCode, s[i]) is the most common call.
	if len(units) == 1 && units[0] < 0x80 {
		return liveASCIIStrings[units[0]]
	}
	var b strings.Builder
	b.Grow(len(units)) // exact for ASCII; one regrow at most otherwise
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u >= 0xd800 && u <= 0xdbff && i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			b.WriteRune(utf16.DecodeRune(rune(u), rune(units[i+1])))
			i++
		} else if u >= 0xd800 && u <= 0xdfff {
			b.WriteByte(0xe0 | byte(u>>12))
			b.WriteByte(0x80 | byte(u>>6&63))
			b.WriteByte(0x80 | byte(u&63))
		} else {
			b.WriteRune(rune(u))
		}
	}
	return b.String()
}

// UTF16Units decodes ordinary UTF-8 and the isolated-surrogate WTF-8
// encodings produced by UTF16String without replacing JavaScript code units.
func UTF16Units(s string) []uint16 {
	units := make([]uint16, 0, len(s))
	for len(s) > 0 {
		if len(s) >= 3 && s[0] == 0xed && s[1] >= 0xa0 && s[1] <= 0xbf && s[2]&0xc0 == 0x80 {
			units = append(units, uint16(s[0]&15)<<12|uint16(s[1]&63)<<6|uint16(s[2]&63))
			s = s[3:]
			continue
		}
		r, n := utf8.DecodeRuneInString(s)
		units = utf16.AppendRune(units, r)
		s = s[n:]
	}
	return units
}

// quoteUTF16 is valid both as a JSON string token and as a JavaScript string
// literal. Unlike strconv.Quote, it emits isolated surrogates as \uXXXX.
func quoteUTF16(s string) string {
	return quoteUTF16Lines(s, true)
}

// JSON.stringify emits literal U+2028/U+2029, while our JavaScript source
// printer escapes them. Both paths preserve every original UTF-16 code unit.
func quoteUTF16Lines(s string, escapeLines bool) string {
	var b strings.Builder
	b.WriteByte('"')
	units := UTF16Units(s)
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch u {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(byte(u))
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if u >= 0xd800 && u <= 0xdbff && i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
				b.WriteRune(utf16.DecodeRune(rune(u), rune(units[i+1])))
				i++
			} else if u < 32 || u >= 0xd800 && u <= 0xdfff || escapeLines && (u == 0x2028 || u == 0x2029) {
				fmt.Fprintf(&b, `\u%04x`, u)
			} else {
				b.WriteRune(rune(u))
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// parseUTF16JSON preserves unpaired \u escapes, which encoding/json replaces.
func parseUTF16JSON(data []byte) (string, error) {
	data = []byte(strings.TrimSpace(string(data)))
	if !json.Valid(data) || len(data) < 2 || data[0] != '"' {
		return "", fmt.Errorf("expected JSON string")
	}
	var units []uint16
	for i := 1; i < len(data)-1; {
		if data[i] != '\\' {
			r, n := utf8.DecodeRune(data[i:])
			units = utf16.AppendRune(units, r)
			i += n
			continue
		}
		i++
		if data[i] == 'u' {
			u, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
			if err != nil {
				return "", err
			}
			units = append(units, uint16(u))
			i += 5
			continue
		}
		u := uint16(data[i])
		switch data[i] {
		case 'b':
			u = '\b'
		case 'f':
			u = '\f'
		case 'n':
			u = '\n'
		case 'r':
			u = '\r'
		case 't':
			u = '\t'
		}
		units = append(units, u)
		i++
	}
	return UTF16String(units), nil
}

// The JSON-facing string fields use raw quoted tokens so encoding/json never
// normalizes isolated surrogates into U+FFFD.
func (p Program) MarshalJSON() ([]byte, error) {
	var table, legacy json.RawMessage
	if p.StringTable != nil {
		table = json.RawMessage(quoteUTF16(*p.StringTable))
	}
	if p.LegacyTable != nil {
		legacy = json.RawMessage(quoteUTF16(*p.LegacyTable))
	}
	return json.Marshal(struct {
		Ints   []int64         `json:"ints"`
		Table  json.RawMessage `json:"string_table,omitempty"`
		Legacy json.RawMessage `json:"P_Q,omitempty"`
	}{p.Ints, table, legacy})
}

func (p *Program) UnmarshalJSON(data []byte) error {
	var raw struct {
		Ints   []int64         `json:"ints"`
		Table  json.RawMessage `json:"string_table"`
		Legacy json.RawMessage `json:"P_Q"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return err
	}
	result := Program{Ints: raw.Ints}
	for _, field := range []struct {
		raw json.RawMessage
		dst **string
	}{{raw.Table, &result.StringTable}, {raw.Legacy, &result.LegacyTable}} {
		if len(field.raw) == 0 || string(field.raw) == "null" {
			continue
		}
		s, err := parseUTF16JSON(field.raw)
		if err != nil {
			return err
		}
		*field.dst = &s
	}
	*p = result
	return nil
}

func (op Operand) MarshalJSON() ([]byte, error) {
	value := op.Value
	if s, ok := value.(string); ok {
		value = json.RawMessage(quoteUTF16(s))
	}
	return json.Marshal(struct {
		PC    int    `json:"pc"`
		Kind  string `json:"kind"`
		Text  string `json:"text"`
		Value any    `json:"value,omitempty"`
	}{op.PC, op.Kind, op.Text, value})
}

func (op *Operand) UnmarshalJSON(data []byte) error {
	type plain Operand
	var result plain
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	if result.Kind == "string" {
		var raw struct {
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		s, err := parseUTF16JSON(raw.Value)
		if err != nil {
			return err
		}
		result.Value = s
	}
	*op = Operand(result)
	return nil
}

func (v Value) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Kind Kind
		Num  float64
		Str  json.RawMessage
		Bool bool
	}{v.Kind, v.Num, json.RawMessage(quoteUTF16(v.Str)), v.Bool})
}

func (v *Value) UnmarshalJSON(data []byte) error {
	type plain Value
	var result plain
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	var raw struct{ Str json.RawMessage }
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw.Str) != 0 && string(raw.Str) != "null" {
		s, err := parseUTF16JSON(raw.Str)
		if err != nil {
			return err
		}
		result.Str = s
	}
	*v = Value(result)
	return nil
}

// ParseUTF16JSONString decodes a JSON string literal while preserving lone
// surrogates, which encoding/json replaces with U+FFFD. Reference dumps of the
// live string table contain them, so comparisons need the exact units.
func ParseUTF16JSONString(data []byte) (string, error) { return parseUTF16JSON(data) }

var liveASCIIStrings = func() (t [128]string) {
	for i := range t {
		t[i] = string(rune(i))
	}
	return t
}()
