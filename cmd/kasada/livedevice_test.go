package main

import "testing"

// Task 1 of remaining.md §11.86: the device pool must reproduce, exactly, the
// values the fixtures carry today for this machine. The point of the type is to
// name them in one place, not to change them, so this test pins the M5 Pro
// entry to the literals currently installed by the fixtures.
func TestLiveDeviceM5ProMatchesCurrentConstants(t *testing.T) {
	if len(liveDevicePool) != 3 {
		t.Fatalf("device pool holds %d entries, want 3 (Mac, phone, Windows Edge)", len(liveDevicePool))
	}
	d := liveDevicePool[0]
	// livebrowserfixture.go navigator.hardwareConcurrency.
	if d.Cores != 15 {
		t.Errorf("cores = %v, want 15", d.Cores)
	}
	// livenavfixture.go deviceMemory.
	if d.DeviceMemory != 16 {
		t.Errorf("deviceMemory = %v, want 16", d.DeviceMemory)
	}
	// liveprotoreshape.go performance.memory.jsHeapSizeLimit.
	if d.JSHeapSizeLimit != 4395630592 {
		t.Errorf("jsHeapSizeLimit = %v, want 4395630592", d.JSHeapSizeLimit)
	}
	// livegldata.go: the GPU identity this device's canvas/GL tables belong to.
	if d.GLUnmaskedRenderer != liveGLUnmaskedRenderer {
		t.Errorf("renderer = %q, want %q", d.GLUnmaskedRenderer, liveGLUnmaskedRenderer)
	}
	if d.GLUnmaskedVendor != liveGLUnmaskedVendor {
		t.Errorf("vendor = %q, want %q", d.GLUnmaskedVendor, liveGLUnmaskedVendor)
	}
	// The measured display reports 30-bit colour; 24 is the other depth a Mac
	// panel reports, so both are allowed for this device's drawn monitors.
	if got := d.ColorDepths; len(got) != 2 || got[0] != 24 || got[1] != 30 {
		t.Errorf("colorDepths = %v, want [24 30]", got)
	}
	if d.Name == "" {
		t.Error("device name is empty")
	}
}

// liveDeviceForSession must always answer with a pool member, so a session can
// never carry a device that has no measured GL/canvas/audio tables behind it.
func TestLiveDeviceForSessionStaysInPool(t *testing.T) {
	for i := 0; i < 64; i++ {
		d := liveDeviceForSession(uint64(i))
		if d.Name != liveDevicePool[0].Name {
			t.Fatalf("seed %d chose %q, which is not in the pool", i, d.Name)
		}
	}
}
