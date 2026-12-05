package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical.
func TestLiveURIMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveuri-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Result json.RawMessage
			Error  string
			Log    []string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	fn := func(name string) *LiveFunction {
		v, _ := r.Global.Get(str(name))
		return v.Object.(*LiveFunction)
	}
	all := make([]uint16, 128)
	for i := range all {
		all[i] = uint16(i)
	}
	inputs := map[string]struct {
		f    string
		args []LiveValue
	}{
		"encodeURI:ascii":           {"encodeURI", []LiveValue{str(UTF16String(all))}},
		"encodeURIComponent:ascii":  {"encodeURIComponent", []LiveValue{str(UTF16String(all))}},
		"encodeURI:unicode":         {"encodeURI", []LiveValue{str(UTF16String([]uint16{0xe9, 0x20ac, 0xd83d, 0xde00, 0x7ff, 0x800, 0xffff}))}},
		"encodeURI:lone-high":       {"encodeURI", []LiveValue{str(UTF16String([]uint16{'a', 0xd800}))}},
		"encodeURI:lone-low":        {"encodeURI", []LiveValue{str(UTF16String([]uint16{0xdc00}))}},
		"encodeURI:none":            {"encodeURI", nil},
		"encodeURI:null":            {"encodeURI", []LiveValue{LivePrimitive(Null())}},
		"encodeURI:number":          {"encodeURI", []LiveValue{LivePrimitive(Number(1e21))}},
		"encodeURI:symbol":          {"encodeURI", []LiveValue{{Symbol: NewLiveSymbolWithoutDescription()}}},
		"decodeURI:reserved-kept":   {"decodeURI", []LiveValue{str("%3B%2F%3F%3A%40%26%3D%2B%24%2C%23%20%41")}},
		"decodeURIComponent:all":    {"decodeURIComponent", []LiveValue{str("%3B%2F%3F%3A%40%26%3D%2B%24%2C%23%20%41%c3%a9%F0%9F%98%80")}},
		"decode:lowercase-hex":      {"decodeURIComponent", []LiveValue{str("%e2%82%ac")}},
		"decode:bad-percent":        {"decodeURIComponent", []LiveValue{str("%")}},
		"decode:bad-hex":            {"decodeURIComponent", []LiveValue{str("%zz")}},
		"decode:bad-utf8":           {"decodeURIComponent", []LiveValue{str("%C3")}},
		"decode:overlong":           {"decodeURIComponent", []LiveValue{str("%C0%80")}},
		"decode:surrogate-utf8":     {"decodeURIComponent", []LiveValue{str("%ED%A0%80")}},
		"decode:above-max":          {"decodeURIComponent", []LiveValue{str("%F4%90%80%80")}},
		"decode:continuation-first": {"decodeURIComponent", []LiveValue{str("%80")}},
		"decodeURI:encoded-percent": {"decodeURI", []LiveValue{str("%25")}},
	}
	checked := 0
	for _, c := range fixture.Cases {
		var got any
		gotErr := ""
		if in, ok := inputs[c.Name]; ok {
			v, err := fn(in.f).Call(LivePrimitive(Undefined()), in.args)
			if err != nil {
				var th *LiveThrown
				if !asLiveThrown(err, &th) {
					t.Fatalf("%s: %v", c.Name, err)
				}
				n, _ := th.Value.Object.Get(str("name"))
				gotErr = n.Primitive.Str
				if gotErr == "URIError" {
					if m, _ := th.Value.Object.Get(str("message")); m.Primitive.Str != "URI malformed" {
						t.Errorf("%s: message %q", c.Name, m.Primitive.Str)
					}
				}
			} else {
				got = v.Primitive.Str
			}
		} else if len(c.Name) > 5 && c.Name[len(c.Name)-5:] == ":meta" {
			name := c.Name[:len(c.Name)-5]
			f := fn(name)
			n, _ := f.Get(str("name"))
			l, _ := f.Get(str("length"))
			d, _, _ := r.Global.OwnProperty(str(name))
			p, _ := f.Get(str("prototype"))
			got = []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable, map[bool]string{true: "undefined", false: "object"}[p.Object == nil]}
		} else if c.Name == "encodeURI:coerce" {
			continue // coercion order is covered by ToString fixtures
		} else {
			t.Fatalf("unreconstructed %s", c.Name)
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
		}
		if c.Error == "" {
			gb, _ := json.Marshal(got)
			var w, g any
			_ = json.Unmarshal(c.Result, &w)
			_ = json.Unmarshal(gb, &g)
			wb, _ := json.Marshal(w)
			gb, _ = json.Marshal(g)
			if string(gb) != string(wb) {
				t.Errorf("%s: got %s want %s", c.Name, gb, wb)
			}
		}
		checked++
	}
	if checked != 24 {
		t.Fatalf("checked %d", checked)
	}
}
