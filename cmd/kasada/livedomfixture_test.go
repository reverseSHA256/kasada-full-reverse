package main

import (
	"math"
	"strings"
	"testing"

	"github.com/dop251/goja"
)

// The rendered JS fixture must parse, and its pure value functions must agree
// with the Go ones, or the two sides would not observe identical values.
func TestBootstrapDOMFixtureJSMatchesGo(t *testing.T) {
	rt := goja.New()
	prelude := `var hostEvents=[],cleanWindow={},attached=false;function wire(v){return v}function Blob(){return {}}`
	if _, err := rt.RunString(prelude + bootstrapDOMFixtureJS()); err != nil {
		t.Fatalf("fixture JS: %v", err)
	}
	for _, c := range []struct{ text, font string }{
		{"mmmmmmmmmmlli", "16px 'NoSuchFontXYZ'"},
		{"mmmmmmmmmmlli", "16px 'Georgia', 'NoSuchFontXYZ'"},
		{"", "10px sans-serif"},
		{"é\U0001F600", "x"},
	} {
		v, err := rt.RunString(`(function(){var c=document.createElement("canvas").getContext("2d");c.font=` + jsQuote(c.font) + `;return c.measureText(` + jsQuote(c.text) + `).width})()`)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := v.ToFloat(), domFontWidth(c.text, c.font); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("measureText(%q,%q): js %v go %v", c.text, c.font, got, want)
		}
	}
	v, err := rt.RunString(`(function(){var d=document.createElement("canvas").getContext("2d").getImageData(0,0,3,2).data,o=[];for(var i=0;i<d.length;i++)o.push(d[i]);return o.join(",")})()`)
	if err != nil {
		t.Fatal(err)
	}
	want := ""
	for i := 0; i < 24; i++ {
		if i > 0 {
			want += ","
		}
		want += itoa(int(domImageByte(i)))
	}
	if v.String() != want {
		t.Fatalf("getImageData: js %s go %s", v.String(), want)
	}
	for k, s := range domGLStrings {
		v, err := rt.RunString(`document.createElement("canvas").getContext("webgl2").getParameter(` + itoa(k) + `)`)
		if err != nil {
			t.Fatal(err)
		}
		if v.String() != s {
			t.Fatalf("gl %d: js %q go %q", k, v.String(), s)
		}
	}
}

func jsQuote(s string) string {
	out := []byte{'"'}
	for _, u := range []rune(s) {
		switch {
		case u == '"' || u == '\\':
			out = append(out, '\\', byte(u))
		case u < 0x80:
			out = append(out, byte(u))
		default:
			out = append(out, []byte(string(u))...)
		}
	}
	return string(append(out, '"'))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func domTableJSON(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return jsQuote(x)
	case float64:
		if math.IsInf(x, 0) || math.IsNaN(x) {
			return "null"
		}
		return domJSNumber(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []any:
		out := "["
		for i, item := range x {
			if i > 0 {
				out += ","
			}
			out += domTableJSON(item)
		}
		return out + "]"
	case domObj:
		out, first := "{", true
		// JSON.stringify emits integer-like keys first in ascending order.
		for pass := 0; pass < 2; pass++ {
			for _, kv := range x {
				isIndex := kv.K != "" && strings.Trim(kv.K, "0123456789") == ""
				if (pass == 0) != isIndex {
					continue
				}
				if _, fn := kv.V.(domFn); fn {
					continue
				}
				// domToStringTagKey declares a CLASS NAME, installed as
				// Symbol.toStringTag. A symbol-keyed property is not
				// enumerable by JSON.stringify, so it must not appear here
				// either, or the parity check compares a member against a
				// class name.
				if kv.K == domToStringTagKey {
					continue
				}
				if !first {
					out += ","
				}
				first = false
				out += jsQuote(kv.K) + ":" + domTableJSON(kv.V)
			}
		}
		return out + "}"
	}
	return "?"
}

// The rendered navigator JS must expose exactly the table's values.
func TestBootstrapNavigatorExtraJSMatchesTable(t *testing.T) {
	rt := goja.New()
	if _, err := rt.RunString(`var hostEvents=[];function wire(v){return v}` + bootstrapBrowserProtoJS()); err != nil {
		t.Fatalf("navigator JS: %v", err)
	}
	for _, kv := range domNavigatorExtra {
		if _, fn := kv.V.(domFn); fn {
			v, err := rt.RunString(`typeof navigator[` + jsQuote(kv.K) + `]+":"+navigator[` + jsQuote(kv.K) + `].length`)
			if err != nil {
				t.Fatal(err)
			}
			if want := "function:" + itoa(kv.V.(domFn).Len); v.String() != want {
				t.Fatalf("%s: %s want %s", kv.K, v.String(), want)
			}
			continue
		}
		v, err := rt.RunString(`JSON.stringify(navigator[` + jsQuote(kv.K) + `])`)
		if err != nil {
			t.Fatal(err)
		}
		if want := domTableJSON(kv.V); v.String() != want {
			t.Fatalf("%s: js %s table %s", kv.K, v.String(), want)
		}
	}
}
