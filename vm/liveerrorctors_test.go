package vm

import "testing"

// The NativeError constructors must be REAL, because `instanceof` depends on
// them and `instanceof` steers control flow.
//
// The defect this covers, verified in the source before it was fixed: the
// realm created error OBJECTS with the right prototypes
// (livecore.go:132 builds TypeErrorPrototype and friends, and r.exception uses
// them), but the GLOBAL names were existence-only stubs installed by
// cmd/kasada/live904globalsinstall.go, each with a fresh ordinary
// object as its `prototype`. So `e instanceof TypeError` was FALSE for a
// genuine TypeError, in both realms, and any collector branching on it took
// the wrong branch. No host-API work can mask that, which is why this is
// tested at the realm level rather than through a fixture.
//
// Lengths are the MEASURED ones from cmd/kasada/live904globalsdata.go
// (real Chrome 155): 1 for the six NativeErrors, 2 for AggregateError.
func TestNativeErrorConstructorsExistAndAreConstructible(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }

	for _, name := range []string{"TypeError", "RangeError", "SyntaxError", "URIError", "ReferenceError", "EvalError"} {
		global, err := r.Global.Get(str(name))
		if err != nil {
			t.Fatal(err)
		}
		ctor, ok := global.Object.(*LiveFunction)
		if !ok || ctor.construct == nil {
			t.Errorf("%s is %T and not constructible", name, global.Object)
			continue
		}
		length, err := ctor.Get(str("length"))
		if err != nil {
			t.Fatal(err)
		}
		if length.Primitive.Num != 1 {
			t.Errorf("%s.length is %v, want 1", name, length.Primitive.Num)
		}
		ctorName, err := ctor.Get(str("name"))
		if err != nil {
			t.Fatal(err)
		}
		if ctorName.Primitive.Str != name {
			t.Errorf("constructor name is %q, want %q", ctorName.Primitive.Str, name)
		}
		instance, err := ctor.construct([]LiveValue{str("boom")})
		if err != nil {
			t.Errorf("new %s(\"boom\"): %v", name, err)
			continue
		}
		message, err := instance.Object.Get(str("message"))
		if err != nil {
			t.Fatal(err)
		}
		if message.Primitive.Str != "boom" {
			t.Errorf("new %s(\"boom\").message is %q", name, message.Primitive.Str)
		}
		// name comes from the prototype, not the instance.
		instanceName, err := instance.Object.Get(str("name"))
		if err != nil {
			t.Fatal(err)
		}
		if instanceName.Primitive.Str != name {
			t.Errorf("new %s().name is %q, want %q", name, instanceName.Primitive.Str, name)
		}
		// The whole point: both brands must answer true.
		for _, target := range []struct {
			label string
			value LiveValue
		}{{label: name, value: global}, {label: "Error", value: LiveValue{Object: r.Error}}} {
			is, err := LiveInstanceOf(instance, target.value)
			if err != nil {
				t.Fatal(err)
			}
			if !is {
				t.Errorf("new %s() is not instanceof %s", name, target.label)
			}
		}
	}
}

// The regression that matters: an error the REALM ITSELF throws must satisfy
// instanceof. A constructor whose .prototype is not the prototype r.exception
// uses would pass the test above and still fail here.
func TestThrownRealmErrorsSatisfyInstanceof(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }

	for _, c := range []struct {
		name  string
		throw func() error
	}{
		{name: "TypeError", throw: func() error { return r.Coercion.TypeError("thrown by the realm") }},
		{name: "RangeError", throw: func() error { return r.Coercion.RangeError("thrown by the realm") }},
	} {
		thrown := c.throw()
		live, ok := thrown.(*LiveThrown)
		if !ok {
			t.Fatalf("%s did not produce a LiveThrown, got %T", c.name, thrown)
		}
		global, err := r.Global.Get(str(c.name))
		if err != nil {
			t.Fatal(err)
		}
		is, err := LiveInstanceOf(live.Value, global)
		if err != nil {
			t.Fatal(err)
		}
		if !is {
			t.Errorf("a %s thrown by the realm is not instanceof the global %s; "+
				"the global's prototype is not the one r.exception uses", c.name, c.name)
		}
		message, err := live.Value.Object.Get(str("message"))
		if err != nil {
			t.Fatal(err)
		}
		if message.Primitive.Str != "thrown by the realm" {
			t.Errorf("%s message is %q", c.name, message.Primitive.Str)
		}
	}
}

// The constructors inherit from Error, as in every engine:
// Object.getPrototypeOf(TypeError) === Error and
// Object.getPrototypeOf(TypeError.prototype) === Error.prototype. A collector
// walking the chain reads this.
func TestNativeErrorConstructorsInheritFromError(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	for _, name := range []string{"TypeError", "RangeError", "SyntaxError", "URIError", "ReferenceError", "EvalError"} {
		global, err := r.Global.Get(str(name))
		if err != nil {
			t.Fatal(err)
		}
		ctor := global.Object.(*LiveFunction)
		parent, err := ctor.GetPrototypeOf()
		if err != nil {
			t.Fatal(err)
		}
		if parent.Object != LiveObject(r.Error) {
			t.Errorf("getPrototypeOf(%s) is not Error", name)
		}
		prototype, err := ctor.Get(str("prototype"))
		if err != nil {
			t.Fatal(err)
		}
		protoObject, ok := prototype.Object.(*LiveOrdinaryObject)
		if !ok {
			t.Fatalf("%s.prototype is %T", name, prototype.Object)
		}
		grand, err := protoObject.GetPrototypeOf()
		if err != nil {
			t.Fatal(err)
		}
		if grand.Object != LiveObject(r.ErrorPrototype) {
			t.Errorf("getPrototypeOf(%s.prototype) is not Error.prototype", name)
		}
		// constructor must point back, which is how `e.constructor.name` reads.
		back, err := prototype.Object.Get(str("constructor"))
		if err != nil {
			t.Fatal(err)
		}
		if back.Object != LiveObject(ctor) {
			t.Errorf("%s.prototype.constructor does not point back at %s", name, name)
		}
	}
}

// AggregateError carries its errors list. This also unblocks Promise.any's
// all-rejected path, which CLAUDE.md records as an explicit unimplemented
// boundary "because this realm has no AggregateError".
func TestAggregateErrorCarriesItsErrors(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	global, err := r.Global.Get(str("AggregateError"))
	if err != nil {
		t.Fatal(err)
	}
	ctor, ok := global.Object.(*LiveFunction)
	if !ok || ctor.construct == nil {
		t.Fatalf("AggregateError is %T and not constructible", global.Object)
	}
	length, err := ctor.Get(str("length"))
	if err != nil {
		t.Fatal(err)
	}
	if length.Primitive.Num != 2 {
		t.Errorf("AggregateError.length is %v, want 2 (measured)", length.Primitive.Num)
	}
	list, err := r.newArray([]LiveValue{str("first"), str("second")})
	if err != nil {
		t.Fatal(err)
	}
	instance, err := ctor.construct([]LiveValue{list, str("all failed")})
	if err != nil {
		t.Fatal(err)
	}
	message, err := instance.Object.Get(str("message"))
	if err != nil {
		t.Fatal(err)
	}
	if message.Primitive.Str != "all failed" {
		t.Errorf("message is %q", message.Primitive.Str)
	}
	errors, err := instance.Object.Get(str("errors"))
	if err != nil {
		t.Fatal(err)
	}
	if errors.Object == nil {
		t.Fatal("AggregateError carries no errors property")
	}
	count, err := errors.Object.Get(str("length"))
	if err != nil {
		t.Fatal(err)
	}
	if count.Primitive.Num != 2 {
		t.Errorf("errors.length is %v, want 2", count.Primitive.Num)
	}
	first, err := errors.Object.Get(str("0"))
	if err != nil {
		t.Fatal(err)
	}
	if first.Primitive.Str != "first" {
		t.Errorf("errors[0] is %q", first.Primitive.Str)
	}
	name, err := instance.Object.Get(str("name"))
	if err != nil {
		t.Fatal(err)
	}
	if name.Primitive.Str != "AggregateError" {
		t.Errorf("name is %q", name.Primitive.Str)
	}
}
