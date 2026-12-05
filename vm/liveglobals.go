package vm

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var liveFloatPrefix = regexp.MustCompile(`^[+-]?(Infinity|([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?)`)

func (r *LiveCoreRealm) parseFloat(_ LiveValue, args []LiveValue) (LiveValue, error) {
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	text = strings.TrimLeftFunc(text, isJSSpace)
	prefix := liveFloatPrefix.FindString(text)
	n := liveCanonicalNaN()
	if prefix != "" {
		switch prefix {
		case "Infinity", "+Infinity":
			n = math.Inf(1)
		case "-Infinity":
			n = math.Inf(-1)
		default:
			n, err = strconv.ParseFloat(prefix, 64)
			if err != nil && !math.IsInf(n, 0) && n != 0 {
				return LiveValue{}, fmt.Errorf("Go decimal prefix conversion: %w", err)
			}
		}
	}
	return LivePrimitive(Number(n)), nil
}

func (r *LiveCoreRealm) parseInt(_ LiveValue, args []LiveValue) (LiveValue, error) {
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	text = strings.TrimLeftFunc(text, isJSSpace)
	negative := false
	if strings.HasPrefix(text, "+") || strings.HasPrefix(text, "-") {
		negative = text[0] == '-'
		text = text[1:]
	}
	radix, err := r.Coercion.ToNumber(liveArgument(args, 1))
	if err != nil {
		return LiveValue{}, err
	}
	base := int(toInt32(radix))
	strip := true
	if base != 0 {
		if base < 2 || base > 36 {
			return LivePrimitive(Number(liveCanonicalNaN())), nil
		}
		strip = base == 16
	} else {
		base = 10
	}
	if strip && len(text) >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X') {
		text = text[2:]
		base = 16
	}
	end := 0
	for end < len(text) {
		c := text[end]
		digit := -1
		switch {
		case c >= '0' && c <= '9':
			digit = int(c - '0')
		case c >= 'a' && c <= 'z':
			digit = int(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			digit = int(c-'A') + 10
		}
		if digit < 0 || digit >= base {
			break
		}
		end++
	}
	if end == 0 {
		return LivePrimitive(Number(liveCanonicalNaN())), nil
	}
	integer, ok := new(big.Int).SetString(text[:end], base)
	if !ok {
		return LiveValue{}, fmt.Errorf("Go integer prefix conversion rejected validated digits")
	}
	n, _ := new(big.Float).SetInt(integer).Float64()
	if negative {
		n = -n
	}
	return LivePrimitive(Number(n)), nil
}

func (r *LiveCoreRealm) installGlobals() error {
	for _, spec := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"parseFloat", 1, r.parseFloat}, {"parseInt", 2, r.parseInt},
		{"isFinite", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			n, err := r.Coercion.ToNumber(liveArgument(args, 0))
			return LivePrimitive(Bool(!math.IsNaN(n) && !math.IsInf(n, 0))), err
		}},
		{"isNaN", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			n, err := r.Coercion.ToNumber(liveArgument(args, 0))
			return LivePrimitive(Bool(math.IsNaN(n))), err
		}},
	} {
		f, err := r.NativeFunction(spec.name, spec.length, false, spec.body)
		if err != nil {
			return err
		}
		if err = r.define(r.Global, spec.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	return r.installDate()
}
