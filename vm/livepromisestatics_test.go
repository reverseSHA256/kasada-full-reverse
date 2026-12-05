package vm

import "testing"

// Promise.reject must return a promise REJECTED with its argument.
//
// This realm had no Promise.reject at all: livepromise.go installed only
// resolve, race and all. remaining.md §1.3 had already recorded the symptom
// ("a test reaching for it fails with 'call target requires a callable Go host
// object'") without recording it as a gap.
//
// MEASURED in real Chrome 155 on https://www.twitch.tv/:
// Object.getOwnPropertyNames(Promise) is
// "length,name,prototype,all,allSettled,any,race,resolve,reject,withResolvers,try".
// So five statics were missing, reject among them.
//
// Spec reference is ES2026 27.2.4.6; Node/V8 is the baseline engine.
func TestPromiseRejectRejectsWithItsArgument(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	undefined := LivePrimitive(Undefined())

	rejectStatic, err := r.Promise.Get(str("reject"))
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := liveInvoke(rejectStatic, LiveValue{Object: r.Promise}, []LiveValue{str("boom")})
	if err != nil {
		t.Fatal(err)
	}
	var settled string
	var got []LiveValue
	record := func(kind string) LiveValue {
		f, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			settled, got = kind, args
			return undefined, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	then, err := r.GetProperty(rejected, str("then"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = liveInvoke(then, rejected, []LiveValue{record("fulfilled"), record("rejected")}); err != nil {
		t.Fatal(err)
	}
	if err = r.DrainMicrotasks(10000); err != nil {
		t.Fatal(err)
	}
	if settled != "rejected" {
		t.Fatalf("Promise.reject settled %q, want \"rejected\"", settled)
	}
	if len(got) != 1 || got[0].Primitive.Str != "boom" {
		t.Fatalf("rejection reason %#v, want \"boom\"", got)
	}
}

// The Promise constructor's own names must be the ones real Chrome 155 reports,
// in Chrome's order. The SDK reads global and constructor own names (the `w`
// envelope field and the `ltk` check), so a missing static is observable twice:
// once as a capability and once as a name-list difference.
func TestPromiseOwnNamesMatchRealChrome(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	// MEASURED, real Chrome 155, https://www.twitch.tv/, 2026-10-20.
	want := []string{"length", "name", "prototype", "all", "allSettled", "any",
		"race", "resolve", "reject", "withResolvers", "try"}
	keys, err := r.Promise.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, key := range keys {
		if key.Symbol != nil || key.Object != nil {
			continue
		}
		got = append(got, key.Primitive.Str)
	}
	if len(got) != len(want) {
		t.Fatalf("Promise own names %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Promise own name %d is %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
}
