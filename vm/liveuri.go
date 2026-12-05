package vm

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// encodeURI/encodeURIComponent/decodeURI/decodeURIComponent per the observed
// behavior shared by Node, goja and Frida QJS (evidence/2026-10-17/uri/original/):
// UTF-16 input, uppercase hex, URIError("URI malformed") for lone surrogates
// and for invalid, overlong, surrogate or out-of-range UTF-8 escapes.
const liveURIUnescaped = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
const liveURIReserved = ";/?:@&=+$,#"

func (r *LiveCoreRealm) uriError() error { return r.exception(r.URIErrorPrototype, "URI malformed") }

func (r *LiveCoreRealm) uriEncode(input LiveValue, keep string) (LiveValue, error) {
	text, err := r.Coercion.ToString(input)
	if err != nil {
		return LiveValue{}, err
	}
	units := UTF16Units(text)
	var b strings.Builder
	for k := 0; k < len(units); k++ {
		u := units[k]
		if u < 128 && strings.IndexByte(keep, byte(u)) >= 0 {
			b.WriteByte(byte(u))
			continue
		}
		cp := rune(u)
		switch {
		case u >= 0xDC00 && u <= 0xDFFF:
			return LiveValue{}, r.uriError()
		case u >= 0xD800 && u <= 0xDBFF:
			if k+1 >= len(units) || units[k+1] < 0xDC00 || units[k+1] > 0xDFFF {
				return LiveValue{}, r.uriError()
			}
			cp = 0x10000 + (rune(u)-0xD800)<<10 + rune(units[k+1]) - 0xDC00
			k++
		}
		var buf [4]byte
		n := utf8.EncodeRune(buf[:], cp)
		for _, c := range buf[:n] {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return LivePrimitive(String(b.String())), nil
}

// liveHexByte reads "%XX" at k; callers guarantee k+2 is in range.
func liveHexByte(units []uint16, k int) (byte, bool) {
	val := func(u uint16) (byte, bool) {
		switch {
		case u >= '0' && u <= '9':
			return byte(u - '0'), true
		case u >= 'a' && u <= 'f':
			return byte(u-'a') + 10, true
		case u >= 'A' && u <= 'F':
			return byte(u-'A') + 10, true
		}
		return 0, false
	}
	if units[k] != '%' {
		return 0, false
	}
	h, ok1 := val(units[k+1])
	l, ok2 := val(units[k+2])
	return h<<4 | l, ok1 && ok2
}

func (r *LiveCoreRealm) uriDecode(input LiveValue, preserve string) (LiveValue, error) {
	text, err := r.Coercion.ToString(input)
	if err != nil {
		return LiveValue{}, err
	}
	units := UTF16Units(text)
	out := make([]uint16, 0, len(units))
	for k := 0; k < len(units); k++ {
		if units[k] != '%' {
			out = append(out, units[k])
			continue
		}
		start := k
		if k+2 >= len(units) {
			return LiveValue{}, r.uriError()
		}
		first, ok := liveHexByte(units, k)
		if !ok {
			return LiveValue{}, r.uriError()
		}
		k += 2
		if first < 0x80 {
			if strings.IndexByte(preserve, first) >= 0 {
				out = append(out, units[start:k+1]...)
			} else {
				out = append(out, uint16(first))
			}
			continue
		}
		n := 0
		switch {
		case first&0xE0 == 0xC0:
			n = 2
		case first&0xF0 == 0xE0:
			n = 3
		case first&0xF8 == 0xF0:
			n = 4
		default:
			return LiveValue{}, r.uriError()
		}
		bytes := []byte{first}
		for j := 1; j < n; j++ {
			k++
			if k+2 >= len(units) || units[k] != '%' {
				return LiveValue{}, r.uriError()
			}
			c, ok := liveHexByte(units, k)
			if !ok || c&0xC0 != 0x80 {
				return LiveValue{}, r.uriError()
			}
			k += 2
			bytes = append(bytes, c)
		}
		cp, size := utf8.DecodeRune(bytes)
		if size != n || (cp == utf8.RuneError && !(n == 3 && bytes[0] == 0xEF && bytes[1] == 0xBF && bytes[2] == 0xBD)) {
			return LiveValue{}, r.uriError()
		}
		if cp >= 0x10000 {
			cp -= 0x10000
			out = append(out, uint16(0xD800+(cp>>10)), uint16(0xDC00+(cp&0x3FF)))
		} else {
			out = append(out, uint16(cp))
		}
	}
	return LivePrimitive(String(UTF16String(out))), nil
}

func (r *LiveCoreRealm) installURI() error {
	for _, item := range []struct {
		name string
		body func(LiveValue) (LiveValue, error)
	}{
		{"encodeURI", func(v LiveValue) (LiveValue, error) { return r.uriEncode(v, liveURIUnescaped+liveURIReserved) }},
		{"encodeURIComponent", func(v LiveValue) (LiveValue, error) { return r.uriEncode(v, liveURIUnescaped) }},
		{"decodeURI", func(v LiveValue) (LiveValue, error) { return r.uriDecode(v, liveURIReserved) }},
		{"decodeURIComponent", func(v LiveValue) (LiveValue, error) { return r.uriDecode(v, "") }},
	} {
		body := item.body
		f, err := r.NativeFunction(item.name, 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) { return body(liveArgument(args, 0)) })
		if err != nil {
			return err
		}
		if err = r.define(r.Global, item.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	return nil
}
