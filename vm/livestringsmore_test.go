package vm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"testing"
)

type liveStringsMoreValue struct {
	T string          `json:"t"`
	V json.RawMessage `json:"v,omitempty"`
	U []uint16        `json:"u,omitempty"`
}

// Replays every case observed identically in Node, goja and Frida QJS
// (evidence/2026-10-17/strings-more/original/).
func TestLiveMoreStringMethodsMatchOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livestringsmore-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Methods []struct {
			M string                 `json:"m"`
			S []uint16               `json:"s"`
			A []liveStringsMoreValue `json:"a"`
			R liveStringsMoreValue   `json:"r"`
		} `json:"methods"`
		FromCharCode []struct {
			A []liveStringsMoreValue `json:"a"`
			R liveStringsMoreValue   `json:"r"`
		} `json:"fromCharCode"`
	}
	if err = json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(v liveStringsMoreValue) LiveValue {
		switch v.T {
		case "undefined":
			return LivePrimitive(Undefined())
		case "null":
			return LivePrimitive(Null())
		case "string":
			return LivePrimitive(String(UTF16String(v.U)))
		case "number":
			var s string
			_ = json.Unmarshal(v.V, &s)
			switch s {
			case "-0":
				return LivePrimitive(Number(math.Copysign(0, -1)))
			case "NaN":
				return LivePrimitive(Number(math.NaN()))
			case "Infinity":
				return LivePrimitive(Number(math.Inf(1)))
			case "-Infinity":
				return LivePrimitive(Number(math.Inf(-1)))
			}
			n, _ := strconv.ParseFloat(s, 64)
			return LivePrimitive(Number(n))
		case "boolean":
			var x bool
			_ = json.Unmarshal(v.V, &x)
			return LivePrimitive(Bool(x))
		}
		t.Fatalf("unsupported argument kind %s", v.T)
		return LiveValue{}
	}
	var encode func(v LiveValue, err error) string
	encode = func(v LiveValue, err error) string {
		if err != nil {
			var thrown *LiveThrown
			if errors.As(err, &thrown) {
				name, _ := thrown.Value.Object.Get(LivePrimitive(String("name")))
				return `{"t":"throw","v":` + strconv.Quote(name.Primitive.Str) + `}`
			}
			return "go-error:" + err.Error()
		}
		if a, ok := v.Object.(*LiveArray); ok {
			length, _ := a.Get(LivePrimitive(String("length")))
			out := `{"t":"array","v":[`
			for i := 0; i < int(length.Primitive.Num); i++ {
				item, _ := a.Get(LivePrimitive(String(strconv.Itoa(i))))
				if i > 0 {
					out += ","
				}
				out += encode(item, nil)
			}
			return out + "]}"
		}
		switch v.Primitive.Kind {
		case KindUndefined:
			return `{"t":"undefined"}`
		case KindString:
			q, _ := json.Marshal(UTF16Units(v.Primitive.Str))
			if len(UTF16Units(v.Primitive.Str)) == 0 {
				q = []byte("[]")
			}
			return `{"t":"string","u":` + string(q) + `}`
		case KindBoolean:
			return `{"t":"boolean","v":` + strconv.FormatBool(v.Primitive.Bool) + `}`
		case KindNumber:
			n := v.Primitive.Num
			s := strconv.FormatFloat(n, 'f', -1, 64)
			switch {
			case math.IsNaN(n):
				s = "NaN"
			case n == 0 && math.Signbit(n):
				s = "-0"
			}
			return `{"t":"number","v":"` + s + `"}`
		}
		return "?"
	}
	var canonical func(v liveStringsMoreValue) string
	canonical = func(v liveStringsMoreValue) string {
		switch v.T {
		case "string":
			u := v.U
			if u == nil {
				u = []uint16{}
			}
			q, _ := json.Marshal(u)
			return `{"t":"string","u":` + string(q) + "}"
		case "array":
			var items []liveStringsMoreValue
			_ = json.Unmarshal(v.V, &items)
			out := `{"t":"array","v":[`
			for i, item := range items {
				if i > 0 {
					out += ","
				}
				out += canonical(item)
			}
			return out + "]}"
		case "undefined":
			return `{"t":"undefined"}`
		}
		b, _ := json.Marshal(struct {
			T string          `json:"t"`
			V json.RawMessage `json:"v"`
		}{v.T, v.V})
		var x any
		_ = json.Unmarshal(b, &x)
		out, _ := json.Marshal(x)
		return string(out)
	}
	normalize := func(s string) string {
		var x any
		if json.Unmarshal([]byte(s), &x) != nil {
			return s
		}
		out, _ := json.Marshal(x)
		return string(out)
	}
	proto := r.StringPrototype
	failures := 0
	for _, c := range report.Methods {
		method, err := proto.Get(LivePrimitive(String(c.M)))
		if err != nil || method.Object == nil {
			t.Fatalf("missing String.prototype.%s", c.M)
		}
		args := make([]LiveValue, len(c.A))
		for i, a := range c.A {
			args[i] = decode(a)
		}
		got := normalize(encode(method.Object.(LiveCallable).Call(LivePrimitive(String(UTF16String(c.S))), args)))
		if want := canonical(c.R); got != want {
			failures++
			if failures < 15 {
				t.Errorf("%s(%v, %s): go %s original %s", c.M, c.S, mustJSON(c.A), got, want)
			}
		}
	}
	fromCharCode, _ := r.String.Get(LivePrimitive(String("fromCharCode")))
	for _, c := range report.FromCharCode {
		args := make([]LiveValue, len(c.A))
		for i, a := range c.A {
			args[i] = decode(a)
		}
		got := normalize(encode(fromCharCode.Object.(LiveCallable).Call(LiveValue{Object: r.String}, args)))
		if want := canonical(c.R); got != want {
			failures++
			t.Errorf("fromCharCode(%s): go %s original %s", mustJSON(c.A), got, want)
		}
	}
	if failures > 0 {
		t.Fatalf("%d of %d cases differ", failures, len(report.Methods)+len(report.FromCharCode))
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
