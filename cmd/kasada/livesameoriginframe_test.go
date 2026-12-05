package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// The three direct permission probes the program runs in the /fp iframe
// (operands, step ~220,300-222,000 on the sso document): fullscreen ->
// document.fullscreenEnabled, bluetooth -> navigator.bluetooth
// .getAvailability(), push -> navigator.serviceWorker.getRegistration() and
// its pushManager. Real Mac Chrome 157 on sso, where the iframe is same-origin
// with the page and the page has a service worker at scope "/", answers
// granted / prompt / prompt (config/devices/mac-chrome, row 97). A cross-site iframe
// (twitch) is blocked by Permissions Policy and keeps denied / denied / throw.
func liveSameOriginProbeRealm(t *testing.T, parent string) *vm.LiveCoreRealm {
	t.Helper()
	old := liveParentURL
	liveParentURL = parent
	t.Cleanup(func() { liveParentURL = old })
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installLive904Fixtures(r); err != nil {
		t.Fatal(err)
	}
	return r
}

func liveProbeGet(t *testing.T, r *vm.LiveCoreRealm, base vm.LiveValue, path ...string) vm.LiveValue {
	t.Helper()
	for _, name := range path {
		v, err := r.GetProperty(base, vm.LivePrimitive(vm.String(name)))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		base = v
	}
	return base
}

func liveProbeCall(t *testing.T, r *vm.LiveCoreRealm, receiver vm.LiveValue, method string, args ...vm.LiveValue) *vm.LivePromise {
	t.Helper()
	fn := liveProbeGet(t, r, receiver, method)
	callable, ok := fn.Object.(vm.LiveCallable)
	if !ok {
		t.Fatalf("%s is not callable", method)
	}
	v, err := callable.Call(receiver, args)
	if err != nil {
		t.Fatalf("call %s: %v", method, err)
	}
	p, ok := v.Object.(*vm.LivePromise)
	if !ok {
		t.Fatalf("%s did not return a promise", method)
	}
	return p
}

func liveProbeOrigin(t *testing.T) string {
	t.Helper()
	r := liveSameOriginProbeRealm(t, "")
	origin := liveProbeGet(t, r, vm.LiveValue{Object: r.Global}, "location", "origin")
	if origin.Object != nil || origin.Primitive.Str == "" {
		t.Fatal("realm has no location.origin")
	}
	return origin.Primitive.Str
}

func TestSameOriginFrameAnswersThePermissionProbesAsChrome(t *testing.T) {
	r := liveSameOriginProbeRealm(t, liveProbeOrigin(t)+"/login?app=email")
	global := vm.LiveValue{Object: r.Global}

	enabled := liveProbeGet(t, r, global, "document", "fullscreenEnabled")
	if enabled.Object != nil || enabled.Primitive.Kind != vm.KindBoolean || !enabled.Primitive.Bool {
		t.Fatalf("document.fullscreenEnabled = %#v, want true", enabled.Primitive)
	}

	available := liveProbeCall(t, r, liveProbeGet(t, r, global, "navigator", "bluetooth"), "getAvailability")
	if available.State != "fulfilled" || available.Result.Primitive.Kind != vm.KindBoolean || !available.Result.Primitive.Bool {
		t.Fatalf("bluetooth.getAvailability() = %s %#v, want fulfilled true", available.State, available.Result.Primitive)
	}

	registration := liveProbeCall(t, r, liveProbeGet(t, r, global, "navigator", "serviceWorker"), "getRegistration")
	if registration.State != "fulfilled" || registration.Result.Object == nil {
		t.Fatalf("serviceWorker.getRegistration() = %s, want a registration", registration.State)
	}
	state := liveProbeCall(t, r, liveProbeGet(t, r, registration.Result, "pushManager"), "permissionState")
	if state.State != "fulfilled" || state.Result.Primitive.Str != "prompt" {
		t.Fatalf("pushManager.permissionState() = %s %q, want fulfilled prompt", state.State, state.Result.Primitive.Str)
	}
}

func TestCrossSiteFrameKeepsThePermissionProbesBlocked(t *testing.T) {
	r := liveSameOriginProbeRealm(t, "https://www.other-site.example/")
	global := vm.LiveValue{Object: r.Global}

	enabled := liveProbeGet(t, r, global, "document", "fullscreenEnabled")
	if enabled.Object == nil && enabled.Primitive.Kind == vm.KindBoolean && enabled.Primitive.Bool {
		t.Fatal("document.fullscreenEnabled is true in a cross-site frame")
	}
	available := liveProbeCall(t, r, liveProbeGet(t, r, global, "navigator", "bluetooth"), "getAvailability")
	if available.State != "fulfilled" || available.Result.Primitive.Bool {
		t.Fatalf("bluetooth.getAvailability() = %s %#v, want fulfilled false", available.State, available.Result.Primitive)
	}
	registration := liveProbeCall(t, r, liveProbeGet(t, r, global, "navigator", "serviceWorker"), "getRegistration")
	if registration.State != "fulfilled" || registration.Result.Object != nil {
		t.Fatalf("serviceWorker.getRegistration() = %s, want fulfilled with no registration", registration.State)
	}
}

// sec-ch-ua as real Mac Chrome sends it, two measurements: 156 (no-CDP
// oracle, 2026-10-27) and 157 (its own NetLog, config/devices/mac-chrome
// /kasada-legs.txt, 2026-11-16). 157 changed the greased brand, its version
// AND the order; a 157 version in the 156 pattern is a header no Chrome sends.
func TestClientHintsFollowTheMeasuredChromeVersion(t *testing.T) {
	if got, want := kasadaClientHints(156)["sec-ch-ua"], `"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"`; got != want {
		t.Fatalf("156: %s", got)
	}
	if got, want := kasadaClientHints(157)["sec-ch-ua"], `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"`; got != want {
		t.Fatalf("157: %s", got)
	}
	if got, want := kasadaClientHints(liveChromeMajorVersion)["sec-ch-ua"], liveChromeClientHints()["sec-ch-ua"]; got != want {
		t.Fatalf("the solve header %s disagrees with the declared Mac hints %s", got, want)
	}
}
