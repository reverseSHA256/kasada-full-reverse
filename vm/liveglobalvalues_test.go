package vm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"
)

// The 904 program reads global NaN and tests it with x !== x, so a realm
// without that property silently changes the program's control flow. These are
// the descriptors and values observed in the ORIGINAL engines.
func TestLiveRealmGlobalValuePropertiesMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveglobalvalues-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Baseline string `json:"baseline"`
		Results  []struct {
			Name           string `json:"name"`
			Present        bool   `json:"present"`
			Writable       bool   `json:"writable"`
			Enumerable     bool   `json:"enumerable"`
			Configurable   bool   `json:"configurable"`
			HasGetter      bool   `json:"has_getter"`
			Kind           string `json:"kind"`
			Text           string `json:"text"`
			SelfInequality bool   `json:"self_inequality"`
			NumberBits     string `json:"number_bits"`
		} `json:"results"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Baseline != "node" || len(fixture.Results) != 3 {
		t.Fatalf("unexpected fixture: %q with %d results", fixture.Baseline, len(fixture.Results))
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range fixture.Results {
		key := LivePrimitive(String(want.Name))
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			t.Fatal(err)
		}
		if present != want.Present {
			t.Fatalf("%s present=%t, original %t", want.Name, present, want.Present)
		}
		if property.Writable != want.Writable || property.Enumerable != want.Enumerable || property.Configurable != want.Configurable {
			t.Fatalf("%s descriptor writable=%t enumerable=%t configurable=%t, original %t/%t/%t",
				want.Name, property.Writable, property.Enumerable, property.Configurable,
				want.Writable, want.Enumerable, want.Configurable)
		}
		if property.Accessor {
			t.Fatalf("%s is an accessor; the original is a data property", want.Name)
		}
		value := property.Value
		if value.Object != nil || value.Symbol != nil {
			t.Fatalf("%s is not a primitive", want.Name)
		}
		if got := typeOf(value.Primitive); got != want.Kind {
			t.Fatalf("%s typeof %q, original %q", want.Name, got, want.Kind)
		}
		if got := toString(value.Primitive); got != want.Text {
			t.Fatalf("%s String() %q, original %q", want.Name, got, want.Text)
		}
		// x !== x is exactly the test the 904 program performs.
		self := binary("!==", value.Primitive, value.Primitive)
		if self.Bool != want.SelfInequality {
			t.Fatalf("%s self-inequality %t, original %t", want.Name, self.Bool, want.SelfInequality)
		}
		if want.NumberBits != "" {
			got := math.Float64bits(value.Primitive.Num)
			var expected uint64
			if _, err := fmtSscanHex(want.NumberBits, &expected); err != nil {
				t.Fatal(err)
			}
			if got != expected {
				t.Fatalf("%s bits %016x, original %s", want.Name, got, want.NumberBits)
			}
		}
	}
}

func fmtSscanHex(text string, out *uint64) (int, error) {
	value, err := parseHexUint64(text)
	*out = value
	return 1, err
}

func parseHexUint64(text string) (uint64, error) {
	var value uint64
	for _, c := range text {
		value <<= 4
		switch {
		case c >= '0' && c <= '9':
			value |= uint64(c - '0')
		case c >= 'a' && c <= 'f':
			value |= uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			value |= uint64(c-'A') + 10
		default:
			return 0, errHexDigit
		}
	}
	return value, nil
}

var errHexDigit = errors.New("invalid hex digit in fixture")
