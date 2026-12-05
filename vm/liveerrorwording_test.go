package vm

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// The 904 trace comparison includes thrown values, so error messages the realm
// produces must be V8's exact text, not merely the right error type. These are
// the messages the ORIGINAL engines produce; Node is the baseline.
func TestLiveRealmErrorWordingMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/liveerrorwording-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Baseline string `json:"baseline"`
		Results  []struct {
			Name      string `json:"name"`
			Threw     bool   `json:"threw"`
			ErrorName string `json:"errorName"`
			Message   string `json:"message"`
		} `json:"results"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Baseline != "node" {
		t.Fatalf("unexpected fixture provenance %q", fixture.Baseline)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	bindOn := func(receiver LiveValue) func() error {
		return func() error {
			method, err := r.FunctionPrototype.Get(str("bind"))
			if err != nil {
				return err
			}
			callable, ok := method.Object.(LiveCallable)
			if !ok {
				return errors.New("Function.prototype.bind is not callable")
			}
			_, err = callable.Call(receiver, nil)
			return err
		}
	}
	// Only the sites the realm already implements are compared; the rest of the
	// fixture documents wording for sites the 904 trace has not reached yet.
	covered := map[string]func() error{
		"bind-undefined": bindOn(LivePrimitive(Undefined())),
		"bind-null":      bindOn(LivePrimitive(Null())),
		"bind-string":    bindOn(str("x")),
		"bind-number":    bindOn(LivePrimitive(Number(1))),
	}
	compared := 0
	for _, want := range fixture.Results {
		body, ok := covered[want.Name]
		if !ok {
			continue
		}
		if !want.Threw {
			t.Fatalf("fixture case %q did not throw in the original", want.Name)
		}
		err := body()
		if err == nil {
			t.Fatalf("%s did not throw; original: %s: %s", want.Name, want.ErrorName, want.Message)
		}
		var thrown *LiveThrown
		if !errors.As(err, &thrown) || thrown.Value.Object == nil {
			t.Fatalf("%s produced %v, not a thrown JavaScript error", want.Name, err)
		}
		name, err := thrown.Value.Object.Get(str("name"))
		if err != nil {
			t.Fatal(err)
		}
		message, err := thrown.Value.Object.Get(str("message"))
		if err != nil {
			t.Fatal(err)
		}
		if name.Primitive.Str != want.ErrorName {
			t.Fatalf("%s error name %q, original %q", want.Name, name.Primitive.Str, want.ErrorName)
		}
		if message.Primitive.Str != want.Message {
			t.Fatalf("%s message %q, original %q", want.Name, message.Primitive.Str, want.Message)
		}
		compared++
	}
	if compared != len(covered) {
		t.Fatalf("compared %d of %d covered cases", compared, len(covered))
	}
}
