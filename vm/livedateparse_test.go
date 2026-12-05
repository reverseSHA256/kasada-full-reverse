package vm

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestLiveDateISOMatchesOriginal(t *testing.T) {
	raw, err := os.ReadFile("testdata/livedateiso-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var reports []struct {
		Engine, Zone string
		Cases        []struct{ Text, Time, Offset, String string }
	}
	if err = json.Unmarshal(raw, &reports); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 {
		t.Fatal("incomplete zone observations")
	}
	for _, report := range reports {
		t.Run(report.Zone, func(t *testing.T) {
			r, err := NewLiveCoreRealm()
			if err != nil {
				t.Fatal(err)
			}
			r.DateLocation, err = time.LoadLocation(report.Zone)
			if err != nil {
				t.Fatal(err)
			}
			if report.Zone == "Asia/Calcutta" {
				r.DateZoneName = "India Standard Time"
			}
			if report.Engine == "" || len(report.Cases) != 24 {
				t.Fatal("incomplete original ISO date cases")
			}
			key := func(s string) LiveValue { return LivePrimitive(String(s)) }
			for _, want := range report.Cases {
				date, err := r.Date.Construct([]LiveValue{key(want.Text)})
				if err != nil {
					t.Fatalf("%s: %v", want.Text, err)
				}
				for method, expected := range map[string]string{"getTime": want.Time, "getTimezoneOffset": want.Offset, "toString": want.String} {
					fn, err := date.Object.Get(key(method))
					if err != nil {
						t.Fatal(err)
					}
					got, err := fn.Object.(LiveCallable).Call(date, nil)
					if err != nil {
						t.Fatal(err)
					}
					text := got.Primitive.Str
					if got.Primitive.Kind == KindNumber {
						text = strconv.FormatFloat(got.Primitive.Num, 'f', -1, 64)
						if math.IsNaN(got.Primitive.Num) {
							text = "NaN"
						}
					}
					if text != expected {
						t.Errorf("%s %s: Go %q, original %q", want.Text, method, text, expected)
					}
				}
			}
			if _, err := r.Date.Construct([]LiveValue{key("unobserved legacy date")}); err == nil {
				t.Error("unsupported non-ISO parsing must stay an explicit boundary")
			}
		})
	}
}

func TestLiveFunctionToStringProbe(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	fn, err := r.Function.Call(LivePrimitive(Undefined()), []LiveValue{LivePrimitive(String("Function.__proto__.toString.call()"))})
	if err != nil {
		t.Fatal(err)
	}
	_, err = fn.Object.(LiveCallable).Call(LivePrimitive(Undefined()), nil)
	var thrown *LiveThrown
	if !errors.As(err, &thrown) || thrown.Value.Object == nil {
		t.Fatalf("unbound toString probe did not throw a JavaScript error: %v", err)
	}
	message, err := thrown.Value.Object.Get(LivePrimitive(String("message")))
	if err != nil || message.Primitive.Str != "Function.prototype.toString requires that 'this' be a Function" {
		t.Fatalf("unbound toString probe message: %v, %v", message, err)
	}
	// This is compiled behavior: changing the method it reads must change the
	// result rather than producing a hardcoded TypeError.
	calls := 0
	replacement, err := r.NativeFunction("toString", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
		calls++
		return LivePrimitive(String("custom")), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = r.FunctionPrototype.Set(LivePrimitive(String("toString")), LiveValue{Object: replacement}); err != nil {
		t.Fatal(err)
	}
	got, err := fn.Object.(LiveCallable).Call(LivePrimitive(Undefined()), nil)
	if err != nil || got.Primitive.Kind != KindUndefined || calls != 1 {
		t.Fatalf("mutated toString: %v, %v, calls=%d", got, err, calls)
	}
}

func TestLiveClassExtendsObservedParents(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	host, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Global.Set(key("probeHost"), LiveValue{Object: host}); err != nil {
		t.Fatal(err)
	}
	fn, err := r.Function.Call(LivePrimitive(Undefined()), []LiveValue{key("class Blah extends probeHost.value {}")})
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Object", "MimeTypeArray", "PluginArray"} {
		t.Run(label, func(t *testing.T) {
			parent, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				t.Fatal(err)
			}
			if label != "Object" {
				parent.SetV8DisplayName(label)
			}
			// V8 formats internal type information without calling either of
			// these user hooks, even when the object spoofs another tag.
			getter, err := r.NativeFunction("get", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
				t.Fatal("error rendering invoked a user getter")
				return LiveValue{}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = parent.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}}); err != nil {
				t.Fatal(err)
			}
			if err = host.Set(key("value"), LiveValue{Object: parent}); err != nil {
				t.Fatal(err)
			}
			_, err = fn.Object.(LiveCallable).Call(LivePrimitive(Undefined()), nil)
			var thrown *LiveThrown
			if !errors.As(err, &thrown) || thrown.Value.Object == nil {
				t.Fatalf("class did not throw a TypeError: %v", err)
			}
			message, err := thrown.Value.Object.Get(key("message"))
			if err != nil {
				t.Fatal(err)
			}
			want := "Class extends value #<" + label + "> is not a constructor or null"
			if message.Primitive.Str != want {
				t.Fatalf("message %q, original %q", message.Primitive.Str, want)
			}
		})
	}
}

func TestLiveEmptyFunctionConstructor(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	var previous LiveObject
	for _, args := range [][]LiveValue{nil, {LivePrimitive(String(""))}} {
		fn, err := r.Function.Call(LivePrimitive(Undefined()), args)
		if err != nil {
			t.Fatal(err)
		}
		if fn.Object == previous {
			t.Fatal("Function must return a fresh function")
		}
		previous = fn.Object
		f, ok := fn.Object.(*LiveFunction)
		if !ok || f.FunctionSource() != "function anonymous(\n) {\n\n}" {
			t.Fatalf("unexpected empty function: %v", fn)
		}
		got, err := f.Call(LivePrimitive(Undefined()), []LiveValue{LivePrimitive(Number(1))})
		if err != nil || got.Primitive.Kind != KindUndefined {
			t.Fatalf("empty call: %v, %v", got, err)
		}
		instance, err := f.Construct(nil)
		if err != nil || instance.Object == nil {
			t.Fatalf("empty construct: %v, %v", instance, err)
		}
		prototype, _ := f.Get(LivePrimitive(String("prototype")))
		if instance.Object.(*LiveOrdinaryObject).OrdinaryPrototype().Object != prototype.Object {
			t.Fatal("constructed instance has wrong prototype")
		}
	}
}
