package vm

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Running the real 904 program in Go stopped where it reads Math.clz32, which
// the realm did not implement. These are the results the ORIGINAL engines
// produce over a fixed input matrix, Node being the baseline.
func TestLiveRealmExtraMathMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livemathextra-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Baseline string   `json:"baseline"`
		Methods  []string `json:"methods"`
		Results  []struct {
			Method  string `json:"method"`
			Input   string `json:"input"`
			Present *bool  `json:"present"`
			Length  *int   `json:"length"`
			Name    string `json:"name"`
			Error   string `json:"error"`
			Result  *struct {
				Kind    string `json:"kind"`
				Bits    string `json:"bits"`
				Text    string `json:"text"`
				Boolean bool   `json:"boolean"`
			} `json:"result"`
		} `json:"results"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Baseline != "node" || len(fixture.Methods) == 0 {
		t.Fatalf("unexpected fixture provenance %q", fixture.Baseline)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	inputs := liveMathExtraTestInputs()
	cases, declaredDifferences := 0, 0
	for _, want := range fixture.Results {
		property, err := r.Math.Get(LivePrimitive(String(want.Method)))
		if err != nil {
			t.Fatal(err)
		}
		callable, ok := property.Object.(LiveCallable)
		if !ok {
			t.Fatalf("Math.%s is not callable in the Go realm", want.Method)
		}
		if want.Present != nil {
			// The descriptor row: check presence, length and name only.
			if !*want.Present {
				t.Fatalf("fixture says Math.%s is absent in the original", want.Method)
			}
			length, err := property.Object.Get(LivePrimitive(String("length")))
			if err != nil {
				t.Fatal(err)
			}
			if want.Length != nil && length.Primitive.Num != float64(*want.Length) {
				t.Fatalf("Math.%s length %v, original %d", want.Method, length.Primitive.Num, *want.Length)
			}
			name, err := property.Object.Get(LivePrimitive(String("name")))
			if err != nil {
				t.Fatal(err)
			}
			if name.Primitive.Str != want.Name {
				t.Fatalf("Math.%s name %q, original %q", want.Method, name.Primitive.Str, want.Name)
			}
			continue
		}
		args, known := inputs[want.Input]
		if !known {
			t.Fatalf("no Go input for case %q", want.Input)
		}
		got, callErr := callable.Call(LiveValue{Object: r.Math}, args(r))
		if want.Error != "" {
			if callErr == nil {
				t.Fatalf("Math.%s(%s) returned %v; original threw %s", want.Method, want.Input, got.Primitive.Source(), want.Error)
			}
			cases++
			continue
		}
		if callErr != nil {
			t.Fatalf("Math.%s(%s): %v; original returned a value", want.Method, want.Input, callErr)
		}
		if want.Result == nil || want.Result.Kind != "number" {
			t.Fatalf("unexpected original result kind for %s(%s)", want.Method, want.Input)
		}
		expected, err := parseHexUint64(want.Result.Bits)
		if err != nil {
			t.Fatal(err)
		}
		if got.Object != nil || got.Primitive.Kind != KindNumber {
			t.Fatalf("Math.%s(%s) is not a number", want.Method, want.Input)
		}
		if bits := math.Float64bits(got.Primitive.Num); bits != expected {
			declared := false
			for _, known := range liveMathFdlibmDifferences {
				if known.Method == want.Method && known.Input == want.Input {
					if known.Go != bits || known.V8 != expected {
						t.Fatalf("Math.%s(%s) declared difference changed: go %016x/%016x original %016x/%016x",
							want.Method, want.Input, bits, known.Go, expected, known.V8)
					}
					declared = true
					break
				}
			}
			if !declared {
				t.Fatalf("Math.%s(%s) bits %016x, original %s (undeclared difference)",
					want.Method, want.Input, bits, want.Result.Bits)
			}
			declaredDifferences++
			cases++
			continue
		}
		cases++
	}
	if cases == 0 {
		t.Fatal("no cases compared")
	}
	if declaredDifferences != len(liveMathFdlibmDifferences) {
		t.Fatalf("%d declared fdlibm differences observed, table has %d", declaredDifferences, len(liveMathFdlibmDifferences))
	}
	t.Logf("compared %d original cases, %d declared fdlibm last-bit differences", cases, declaredDifferences)
}

// liveMathExtraTestInputs mirrors the probe's input matrix exactly.
func liveMathExtraTestInputs() map[string]func(*LiveCoreRealm) []LiveValue {
	number := func(n float64) func(*LiveCoreRealm) []LiveValue {
		return func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(Number(n))} }
	}
	text := func(s string) func(*LiveCoreRealm) []LiveValue {
		return func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(String(s))} }
	}
	return map[string]func(*LiveCoreRealm) []LiveValue{
		"nan":          number(math.Float64frombits(0x7ff8000000000000)),
		"+inf":         number(math.Inf(1)),
		"-inf":         number(math.Inf(-1)),
		"+0":           number(0),
		"-0":           number(math.Copysign(0, -1)),
		"1":            number(1),
		"2":            number(2),
		"3":            number(3),
		"2^31-1":       number(2147483647),
		"2^31":         number(2147483648),
		"2^32-1":       number(4294967295),
		"2^32":         number(4294967296),
		"2^32+1":       number(4294967297),
		"-1":           number(-1),
		"-2147483648":  number(-2147483648),
		"0.5":          number(0.5),
		"1.9":          number(1.9),
		"-1.9":         number(-1.9),
		"1e300":        number(1e300),
		"1e-300":       number(1e-300),
		"123456789":    number(123456789),
		"string-8":     text("8"),
		"string-empty": text(""),
		"string-junk":  text("zz"),
		"string-hex":   text("0x10"),
		"undefined":    func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(Undefined())} },
		"null":         func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(Null())} },
		"true":         func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(Bool(true))} },
		"false":        func(*LiveCoreRealm) []LiveValue { return []LiveValue{LivePrimitive(Bool(false))} },
		"no-argument":  func(*LiveCoreRealm) []LiveValue { return nil },
		"array-empty": func(r *LiveCoreRealm) []LiveValue {
			array, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			if err != nil {
				panic(err)
			}
			return []LiveValue{{Object: array}}
		},
		"valueof": func(r *LiveCoreRealm) []LiveValue {
			return []LiveValue{{Object: &liveMathExtraConvertible{value: LivePrimitive(Number(9))}}}
		},
		"valueof-throws": func(r *LiveCoreRealm) []LiveValue {
			return []LiveValue{{Object: &liveMathExtraConvertible{throws: true}}}
		},
		"symbol": func(r *LiveCoreRealm) []LiveValue {
			return []LiveValue{{Symbol: NewLiveSymbol("x")}}
		},
	}
}

// liveMathExtraConvertible stands in for { valueOf: ... } in the probe matrix.
type liveMathExtraConvertible struct {
	value  LiveValue
	throws bool
}

func (o *liveMathExtraConvertible) Get(key LiveValue) (LiveValue, error) {
	if key.Symbol == nil && key.Primitive.Kind == KindString && key.Primitive.Str == "valueOf" {
		return LiveValue{Object: &liveMathExtraValueOf{owner: o}}, nil
	}
	return LivePrimitive(Undefined()), nil
}
func (o *liveMathExtraConvertible) Set(LiveValue, LiveValue) error { return nil }
func (o *liveMathExtraConvertible) Has(key LiveValue) (bool, error) {
	return key.Symbol == nil && key.Primitive.Str == "valueOf", nil
}

type liveMathExtraValueOf struct{ owner *liveMathExtraConvertible }

func (f *liveMathExtraValueOf) Get(LiveValue) (LiveValue, error) {
	return LivePrimitive(Undefined()), nil
}
func (f *liveMathExtraValueOf) Set(LiveValue, LiveValue) error { return nil }
func (f *liveMathExtraValueOf) Has(LiveValue) (bool, error)    { return false, nil }
func (f *liveMathExtraValueOf) FunctionSource() string         { return "function valueOf(){}" }
func (f *liveMathExtraValueOf) Call(LiveValue, []LiveValue) (LiveValue, error) {
	if f.owner.throws {
		return LiveValue{}, &LiveThrown{LivePrimitive(String("convert-failure"))}
	}
	return f.owner.value, nil
}

// liveMathFdlibmDifference records a (method, input) case where Go's standard
// library and V8's fdlibm port disagree in the last mantissa bits. These are
// NOT tolerated silently: the test fails if a case outside this table differs,
// or if a listed case starts matching. Closing them needs a port of V8's
// ieee754 routines, which is only worth doing if the program is observed to
// call these functions — it reads Math.log, and these others only as existence
// probes so far.
type liveMathFdlibmDifference struct {
	Method, Input string
	Go, V8        uint64
}

var liveMathFdlibmDifferences = []liveMathFdlibmDifference{
	{"acos", "0.5", 0x3ff0c152382d7365, 0x3ff0c152382d7366},
	{"cbrt", "0.5", 0x3fe965fea53d6e3c, 0x3fe965fea53d6e3d},
	{"cbrt", "2^32", 0x409965fea53d6e3c, 0x409965fea53d6e3d},
	{"cbrt", "2^32+1", 0x409965fea545e592, 0x409965fea545e591},
	{"cos", "-2147483648", 0x3fce70c2d5131e53, 0x3fce70c2d5131e55},
	{"cos", "123456789", 0x3fc1f4077c91589e, 0x3fc1f4077c91589f},
	{"cos", "2^31", 0x3fce70c2d5131e53, 0x3fce70c2d5131e55},
	{"cos", "2^32+1", 0xbfb726fe54bd570b, 0xbfb726fe54bd570a},
	{"log10", "2^32+1", 0x4023441350a0585a, 0x4023441350a0585b},
	{"log10", "3", 0x3fde8927964fd5fc, 0x3fde8927964fd5fd},
	{"log10", "valueof", 0x3fee8927964fd5fe, 0x3fee8927964fd5fd},
	{"log2", "3", 0x3ff95c01a39fbd69, 0x3ff95c01a39fbd68},
	{"log2", "valueof", 0x40095c01a39fbd69, 0x40095c01a39fbd68},
	{"sin", "1e300", 0xbfea2c16b010e386, 0xbfea2c16b010e385},
	{"sin", "2", 0x3fed18f6ead1b445, 0x3fed18f6ead1b446},
	{"sin", "2^32", 0xbfdd9130288cfb13, 0xbfdd9130288cfb14},
	{"sin", "2^32-1", 0x3fdfc98f21cff7b5, 0x3fdfc98f21cff7b4},
	{"sin", "string-8", 0x3fefa8d2a028cf7a, 0x3fefa8d2a028cf7b},
	{"tan", "-1", 0xbff8eb245cbee3a5, 0xbff8eb245cbee3a6},
	{"tan", "-2147483648", 0x4010564ff9979ed6, 0x4010564ff9979ed5},
	{"tan", "1", 0x3ff8eb245cbee3a5, 0x3ff8eb245cbee3a6},
	{"tan", "123456789", 0x401c3c92fa621ffd, 0x401c3c92fa621ffc},
	{"tan", "1e300", 0x3ff6be411f37ac76, 0x3ff6be411f37ac77},
	{"tan", "2^31", 0xc010564ff9979ed6, 0xc010564ff9979ed5},
	{"tan", "2^31-1", 0x3ff0d68a46946027, 0x3ff0d68a46946026},
	{"tan", "2^32", 0x3fe0ab4777af8b55, 0x3fe0ab4777af8b56},
	{"tan", "2^32+1", 0x4026061735d035d6, 0x4026061735d035d7},
	{"tan", "2^32-1", 0xbfe24fe21b008851, 0xbfe24fe21b008850},
	{"tan", "string-8", 0xc01b32e78f49a1e3, 0xc01b32e78f49a1e4},
	{"tan", "true", 0x3ff8eb245cbee3a5, 0x3ff8eb245cbee3a6},
}
