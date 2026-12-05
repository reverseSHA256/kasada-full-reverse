package main

import (
	"testing"
)

// The phone is pool device 1 and is reached by its user agent, never by a bare
// seed: a seed alone must keep meaning the Mac, so every desktop test, oracle
// and replay stays byte-identical.
func TestMobileDeviceIsNamedByItsUserAgent(t *testing.T) {
	d, ok := liveDeviceForUA(liveAndroidUA)
	if !ok || liveDevicePool[d].Mobile == nil {
		t.Fatalf("android UA maps to device %d (known %v), want the phone", d, ok)
	}
	if d, ok = liveDeviceForUA(liveChromeUA); !ok || d != 0 {
		t.Fatalf("desktop UA maps to device %d (known %v), want 0", d, ok)
	}
	if _, ok = liveDeviceForUA("Mozilla/5.0 other"); ok {
		t.Fatal("an unmeasured user agent must not map to a device")
	}
	for seed := uint64(0); seed < 64; seed++ {
		if got := liveDeviceIndex(seed); got != 0 {
			t.Fatalf("seed %d chose device %d without a config", seed, got)
		}
	}
}

// The static phone session is the measured phone, and every drawn one stays a
// session that phone could report.
func TestMobileSessionsAreCoherent(t *testing.T) {
	d, _ := liveDeviceForUA(liveAndroidUA)
	s := staticMobileSession(d)
	if err := liveSessionCoherent(s); err != nil {
		t.Fatalf("static phone session: %v", err)
	}
	if s.ScreenWidth != 413 || s.ScreenHeight != 919 || s.AvailHeight != 847 || s.AvailTop != 48 || s.ColorDepth != 24 {
		t.Fatalf("static phone screen = %+v", s)
	}
	for seed := uint64(1); seed <= 200; seed++ {
		drawn := newLiveSessionOn(seed, d)
		if drawn.Device != d || drawn.Static {
			t.Fatalf("seed %d: device %d static %v", seed, drawn.Device, drawn.Static)
		}
		if err := liveSessionCoherent(drawn); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if again := newLiveSessionOn(seed, d); again != drawn {
			t.Fatalf("seed %d is not reproducible", seed)
		}
	}
}

// Adding the phone must not move a single desktop draw.
func TestDesktopDrawIsUnchangedByThePool(t *testing.T) {
	s := newLiveSession(1414830578592071899)
	// The session a live twitch solve drew and passed with on 2026-11-14.
	if s.Device != 0 || s.ScreenWidth != 3440 || s.ScreenHeight != 1440 || s.AvailWidth != 3392 ||
		s.AvailLeft != 48 || s.ColorDepth != 24 || s.RTT != 100 || s.Downlink != 3.4 || s.RTC.Ufrag != "6iQJ" {
		t.Fatalf("desktop draw changed: %+v", s)
	}
}

// Pool ORDER is an interface: LIVE_FP_DEVICE and saved child specs carry the
// index. Mac 0, phone 1, Edge 2, whatever order the source files are in.
func TestPoolOrderIsFixed(t *testing.T) {
	want := []string{"mac", "phone", "edge"}
	if len(liveDevicePool) != len(want) {
		t.Fatalf("pool has %d devices, want %d", len(liveDevicePool), len(want))
	}
	for d, tag := range want {
		dev := liveDevicePool[d]
		if dev.Tag != tag {
			t.Fatalf("device %d is %q, want %q", d, dev.Tag, tag)
		}
		if dev.UA == "" || dev.UAMajor == 0 || dev.AcceptLanguage == "" {
			t.Fatalf("device %q lacks its wire identity: %+v", tag, dev)
		}
		if got, ok := liveDeviceForUA(dev.UA); !ok || got != d {
			t.Fatalf("UA of %q maps to device %d (known %v)", tag, got, ok)
		}
	}
}

// The Edge sessions: the static one is the measured PC, drawn ones stay
// possible for it and reproducible.
func TestEdgeSessionsAreCoherent(t *testing.T) {
	d, ok := liveDeviceForUA(liveEdgeUA)
	if !ok {
		t.Fatal("Edge UA has no device")
	}
	s := staticEdgeSession(d)
	if err := liveSessionCoherent(s); err != nil {
		t.Fatalf("static Edge session: %v", err)
	}
	if s.ScreenWidth != 1366 || s.ScreenHeight != 768 || s.AvailHeight != 720 || s.OuterHeight != 720 || s.RTT != 0 {
		t.Fatalf("static Edge session = %+v", s)
	}
	for seed := uint64(1); seed <= 200; seed++ {
		drawn := newLiveSessionOn(seed, d)
		if drawn.Device != d || drawn.Static {
			t.Fatalf("seed %d: device %d static %v", seed, drawn.Device, drawn.Static)
		}
		if err := liveSessionCoherent(drawn); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if again := newLiveSessionOn(seed, d); again != drawn {
			t.Fatalf("seed %d is not reproducible", seed)
		}
	}
}
