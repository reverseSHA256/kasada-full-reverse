package vm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Cases observed in Node, goja and Frida QJS with TZ=UTC
// (evidence/2026-10-17/date/original/). Intl is excluded: it exists only in
// Node and is not part of this port.
func TestLiveDateMatchesOriginalUTC(t *testing.T) {
	b, err := os.ReadFile("testdata/livedate-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]string
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	r.Now = func() float64 { return 1760552620000 }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	construct := func(args ...LiveValue) LiveValue {
		v, err := r.Date.Construct(args)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	call := func(this LiveValue, name string) (LiveValue, error) {
		proto, _ := r.Date.Get(LivePrimitive(String("prototype")))
		f, err := proto.Object.Get(LivePrimitive(String(name)))
		if err != nil {
			return LiveValue{}, err
		}
		return f.Object.(LiveCallable).Call(this, nil)
	}
	text := func(v LiveValue, err error) string {
		if err != nil {
			var thrown *LiveThrown
			if errors.As(err, &thrown) {
				name, _ := thrown.Value.Object.Get(LivePrimitive(String("name")))
				return "throw:" + name.Primitive.Str
			}
			return "go-error:" + err.Error()
		}
		switch v.Primitive.Kind {
		case KindNumber:
			n := v.Primitive.Num
			if math.IsNaN(n) {
				return "NaN"
			}
			if n == 0 && math.Signbit(n) {
				return "-0"
			}
			return strconv.FormatFloat(n, 'f', -1, 64)
		case KindString:
			return v.Primitive.Str
		}
		return "?"
	}
	getTime := func(args ...LiveValue) string { return text(call(construct(args...), "getTime")) }
	empty, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	got := map[string]string{
		"time-number":     getTime(num(1760552620000)),
		"time-zero":       getTime(num(0)),
		"time-neg0":       getTime(num(math.Copysign(0, -1))),
		"time-frac":       getTime(num(1.9)),
		"time-negfrac":    getTime(num(-1.9)),
		"time-max":        getTime(num(8.64e15)),
		"time-over":       getTime(num(8.64e15 + 1)),
		"time-nan":        getTime(num(math.NaN())),
		"time-date":       getTime(construct(num(42))),
		"valueOf":         text(call(construct(num(42)), "valueOf")),
		"tz-number":       text(call(construct(num(1760552620000)), "getTimezoneOffset")),
		"tz-nan":          text(call(construct(num(math.NaN())), "getTimezoneOffset")),
		"getTime-nonDate": text(call(LiveValue{Object: empty}, "getTime")),
		"tz-nonDate":      text(call(LiveValue{Object: empty}, "getTimezoneOffset")),
		"ctor-two-args":   getTime(num(2025), num(0), num(1)),
	}
	length, _ := r.Date.Get(LivePrimitive(String("length")))
	got["Date.length"] = text(length, nil)
	name, _ := r.Date.Get(LivePrimitive(String("name")))
	got["Date.name"] = text(name, nil)
	tag, err := r.objectToString(construct(num(1)), nil)
	got["tag"] = text(tag, err)
	checked := 0
	for _, c := range cases {
		value, ok := got[c[0]]
		if !ok {
			continue
		}
		checked++
		if value != c[1] {
			t.Errorf("%s: go %q original %q", c[0], value, c[1])
		}
	}
	if checked != len(got) {
		t.Fatalf("checked %d of %d Go cases", checked, len(got))
	}
	// new Date() reads the declared clock.
	if v := getTime(); v != "1760552620000" {
		t.Fatalf("new Date() = %s", v)
	}
}

// Function("e","v","e.srcdoc = v;") as observed in Node/goja/Frida QJS
// (evidence/2026-10-17/srcdoc/original/); Node wording for nullish targets.
func TestLiveSrcdocFunctionMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livesrcdoc-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]string
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, c := range cases {
		want[c[0]] = c[1]
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	f, err := r.compileDynamicFunction([]LiveValue{str("e"), str("v"), str("e.srcdoc = v;")})
	if err != nil {
		t.Fatal(err)
	}
	fn := f.Object.(*LiveFunction)
	if got := fn.FunctionSource(); got != want["toString"] {
		t.Fatalf("source %q want %q", got, want["toString"])
	}
	length, _ := fn.Get(str("length"))
	name, _ := fn.Get(str("name"))
	if length.Primitive.Num != 2 || want["length"] != "2" || name.Primitive.Str != want["name"] {
		t.Fatalf("length/name %v %v", length.Primitive.Num, name.Primitive.Str)
	}
	o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	res, err := fn.Call(LivePrimitive(Undefined()), []LiveValue{{Object: o}, str("<p>x</p>")})
	if err != nil || res.Primitive.Kind != KindUndefined {
		t.Fatalf("call: %v %v", res, err)
	}
	v, _ := o.Get(str("srcdoc"))
	if want["call-object"] != `[true,"<p>x</p>"]` || v.Primitive.Str != "<p>x</p>" {
		t.Fatalf("srcdoc %q", v.Primitive.Str)
	}
	for _, c := range []struct {
		name string
		arg  LiveValue
	}{{"call-undefined", LivePrimitive(Undefined())}, {"call-null", LivePrimitive(Null())}} {
		_, err := fn.Call(LivePrimitive(Undefined()), []LiveValue{c.arg, str("x")})
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			t.Fatalf("%s: %v", c.name, err)
		}
		message, _ := thrown.Value.Object.Get(str("message"))
		if got := "throw:TypeError:" + message.Primitive.Str; got != want[c.name] {
			t.Fatalf("%s: %q want %q", c.name, got, want[c.name])
		}
	}
	if _, err = fn.Call(LivePrimitive(Undefined()), []LiveValue{LivePrimitive(Number(5)), str("x")}); err != nil || want["call-number"] != "undefined" {
		t.Fatalf("number target: %v", err)
	}
}

// Function("class kekko extends Function.toString {}") with the V8 wording
// observed in Node (evidence/2026-10-17/kekko/original/).
func TestLiveKekkoFunctionMatchesNode(t *testing.T) {
	b, err := os.ReadFile("testdata/livekekko-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]string
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, c := range cases {
		want[c[0]] = c[1]
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	f, err := r.compileDynamicFunction([]LiveValue{str("class kekko extends Function.toString {}")})
	if err != nil {
		t.Fatal(err)
	}
	fn := f.Object.(*LiveFunction)
	if fn.FunctionSource() != want["toString"] {
		t.Fatalf("source %q", fn.FunctionSource())
	}
	message := func(err error) string {
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			t.Fatalf("not thrown: %v", err)
		}
		m, _ := thrown.Value.Object.Get(str("message"))
		return "throw:TypeError:" + m.Primitive.Str
	}
	_, err = fn.Call(LivePrimitive(Undefined()), nil)
	if got := message(err); got != want["call"] {
		t.Fatalf("call %q want %q", got, want["call"])
	}
	_, err = fn.Construct(nil)
	if got := message(err); got != want["new"] {
		t.Fatalf("new %q want %q", got, want["new"])
	}
}

// Function("navigator.permissions.query().catch(e => e.stack);") as observed
// in Node (evidence/2026-10-17/permissions/original/).
func TestLivePermissionsStackFunctionMatchesNode(t *testing.T) {
	b, err := os.ReadFile("testdata/livepermissions-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]string
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, c := range cases {
		want[c[0]] = c[1]
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	f, err := r.compileDynamicFunction([]LiveValue{str("navigator.permissions.query().catch(e => e.stack);")})
	if err != nil {
		t.Fatal(err)
	}
	fn := f.Object.(*LiveFunction)
	if fn.FunctionSource() != want["toString"] {
		t.Fatalf("source %q", fn.FunctionSource())
	}
	navigator, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err = r.Global.Set(str("navigator"), LiveValue{Object: navigator}); err != nil {
		t.Fatal(err)
	}
	_, err = fn.Call(LivePrimitive(Undefined()), nil)
	var thrown *LiveThrown
	if !errors.As(err, &thrown) {
		t.Fatalf("no-permissions: %v", err)
	}
	m, _ := thrown.Value.Object.Get(str("message"))
	if got := "throw:TypeError:" + m.Primitive.Str; got != want["no-permissions"] {
		t.Fatalf("no-permissions %q want %q", got, want["no-permissions"])
	}
	// With a query/catch pair: record the same observations as the probe.
	log := []string{}
	permissions, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	query, _ := r.NativeFunction("query", 0, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		log = append(log, "query:"+strconv.Itoa(len(args))+":"+strconv.FormatBool(this.Object == LiveObject(permissions)))
		result, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		catch, _ := r.NativeFunction("catch", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			arrow := a[0].Object.(*LiveFunction)
			length, _ := arrow.Get(str("length"))
			name, _ := arrow.Get(str("name"))
			hasPrototype, _ := arrow.Has(str("prototype"))
			errObj, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			_ = errObj.Set(str("stack"), str("S"))
			stack, err := arrow.Call(LivePrimitive(Undefined()), []LiveValue{{Object: errObj}})
			if err != nil {
				return LiveValue{}, err
			}
			log = append(log, "catch:function:"+strconv.Itoa(int(length.Primitive.Num))+`:"`+name.Primitive.Str+`":`+arrow.FunctionSource()+":"+stack.Primitive.Str+":"+strconv.FormatBool(hasPrototype))
			return LivePrimitive(Number(7)), nil
		})
		_ = result.Set(str("catch"), LiveValue{Object: catch})
		return LiveValue{Object: result}, nil
	})
	_ = permissions.Set(str("query"), LiveValue{Object: query})
	_ = navigator.Set(str("permissions"), LiveValue{Object: permissions})
	res, err := fn.Call(LivePrimitive(Undefined()), nil)
	if err != nil || res.Primitive.Kind != KindUndefined || want["with-query"] != "undefined" {
		t.Fatalf("with-query: %v %v", res, err)
	}
	if got := strings.Join(log, "|"); got != want["log"] {
		t.Fatalf("log %q want %q", got, want["log"])
	}
}

// Date.prototype.toString and string coercion in the declared UTC zone, V8
// wording (evidence/2026-10-17/date/original/tostring-node-utc.json).
func TestLiveDateStringMatchesNodeUTC(t *testing.T) {
	b, err := os.ReadFile("testdata/livedatestring-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]string
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	proto, _ := r.Date.Get(str("prototype"))
	toStringFn, _ := proto.Object.Get(str("toString"))
	call := func(this LiveValue) string {
		v, err := toStringFn.Object.(LiveCallable).Call(this, nil)
		if err != nil {
			var thrown *LiveThrown
			if errors.As(err, &thrown) {
				m, _ := thrown.Value.Object.Get(str("message"))
				return "throw:TypeError:" + m.Primitive.Str
			}
			return "go-error:" + err.Error()
		}
		return v.Primitive.Str
	}
	checked := 0
	for _, c := range cases {
		name, want := c[0], c[1]
		var got string
		switch {
		case strings.HasPrefix(name, "toString:"):
			n, err := strconv.ParseFloat(strings.TrimPrefix(name, "toString:"), 64)
			if err != nil {
				n = math.NaN()
			}
			d, err := r.Date.Construct([]LiveValue{LivePrimitive(Number(n))})
			if err != nil {
				t.Fatal(err)
			}
			got = call(d)
		case name == "toString-nonDate":
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			got = call(LiveValue{Object: o})
		case name == "String(date)" || name == "concat":
			d, _ := r.Date.Construct([]LiveValue{LivePrimitive(Number(0))})
			v, err := r.Coercion.Binary("+", str(""), d)
			if err != nil {
				t.Fatal(err)
			}
			got = v.Primitive.Str
		default:
			continue
		}
		checked++
		if got != want {
			t.Errorf("%s: go %q node %q", name, got, want)
		}
	}
	if checked < 14 {
		t.Fatalf("checked %d", checked)
	}
}
