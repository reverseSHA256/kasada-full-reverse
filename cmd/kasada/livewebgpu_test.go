package main

import "testing"

// navigator.gpu.requestAdapter resolved NULL in this realm, and that null is
// the named cause of the four `TypeError: Cannot read properties of null
// (reading 'length')` throws: at step 359,299 the awaited value in scope slot
// 334 is null and `yyx.call(t0, null)` then reads `.length` of it. The promise
// log names the culprits directly -- two
// Promise.race([requestAdapter(...), setTimeout]) promises settling
// `value=NULL` at steps 349,827 and 359,413, each with a reaction attached
// (remaining.md §2.31g, §3.4).
//
// MEASURED, real Google Chrome 155.0.8059.85, https://www.twitch.tv/,
// navigator.webdriver false: requestAdapter() resolves a GPUAdapter and ONLY
// requestAdapter({forceFallbackAdapter:true}) resolves null. A static table
// cannot express that, which is why the fixture's
// `Kind: "resolve", Value: nil` was wrong rather than merely incomplete.
func TestMeasuredWebGPUTablesMatchRealChrome(t *testing.T) {
	if got := len(liveGPUAdapterFeatures); got != 23 {
		t.Errorf("adapter.features has %d entries, want 23 (measured)", got)
	}
	if got := len(liveGPUAdapterLimits); got != 36 {
		t.Errorf("adapter.limits has %d entries, want 36 (measured)", got)
	}
	if got := len(liveGPUAdapterLimitOrder); got != len(liveGPUAdapterLimits) {
		t.Errorf("limit order has %d names for %d limits", got, len(liveGPUAdapterLimits))
	}
	for _, name := range liveGPUAdapterLimitOrder {
		if _, ok := liveGPUAdapterLimits[name]; !ok {
			t.Errorf("limit %q is in the order but has no measured value", name)
		}
	}
	// The adapter identifies this machine, and a wrong vendor is a tell.
	for key, want := range map[string]string{
		"vendor": "apple", "architecture": "metal-3", "device": "", "description": "",
	} {
		if got := liveGPUAdapterInfo[key]; got != want {
			t.Errorf("adapter.info.%s = %q, want %q (measured)", key, got, want)
		}
	}
	if liveGPUPreferredCanvasFormat != "bgra8unorm" {
		t.Errorf("getPreferredCanvasFormat = %q, want \"bgra8unorm\"",
			liveGPUPreferredCanvasFormat)
	}
	// MEASURED: GPUAdapter.prototype carries exactly these, in this order, and
	// `isFallbackAdapter` is NOT among them -- Chrome removed it from the spec,
	// so a realm exposing it would be reporting an older browser.
	want := []string{"features", "limits", "info", "requestDevice", "constructor"}
	if len(liveGPUAdapterPrototypeNames) != len(want) {
		t.Fatalf("GPUAdapter.prototype names %v, want %v",
			liveGPUAdapterPrototypeNames, want)
	}
	for i := range want {
		if liveGPUAdapterPrototypeNames[i] != want[i] {
			t.Fatalf("GPUAdapter.prototype name %d is %q, want %q",
				i, liveGPUAdapterPrototypeNames[i], want[i])
		}
	}
}

// requestAdapter must branch on the descriptor: an adapter for a plain ask, and
// null ONLY for forceFallbackAdapter.
func TestWebGPURequestAdapterAnswersAnAdapterAndNullOnlyForFallback(t *testing.T) {
	if liveGPUFallbackAdapterIsNull != true {
		t.Error("forceFallbackAdapter must resolve null; real Chrome 155 does")
	}
	if liveGPUPlainAdapterIsNull {
		t.Error("requestAdapter() must resolve an adapter, not null; " +
			"the null answer is what left the awaited value null at step 359,299")
	}
}
