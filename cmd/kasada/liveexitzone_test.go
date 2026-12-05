package main

import (
	"strings"
	"testing"
)

// The realm's zone must follow the exit, in all three places the program can
// read it: Intl.DateTimeFormat().resolvedOptions().timeZone, the long name
// Date.prototype.toString prints, and getTimezoneOffset.
func TestApplyExitZoneMovesAllThreeReadings(t *testing.T) {
	t.Cleanup(liveResetZone)
	trace := "ip=203.0.113.10\ncolo=AMM\nloc=JO\ntls=TLSv1.3\n"
	applied := liveApplyExitZone(trace)
	if !applied {
		t.Fatal("a JO exit must set the zone")
	}
	if liveActiveZone.zone != "Asia/Amman" {
		t.Fatalf("zone = %q", liveActiveZone.zone)
	}
	// Measured: V8 has no name for this zone and prints the GMT offset.
	if liveActiveZone.name != "GMT+03:00" {
		t.Fatalf("long name = %q", liveActiveZone.name)
	}
	if liveActiveZone.offsetMinutes != -180 {
		t.Fatalf("offset = %v", liveActiveZone.offsetMinutes)
	}
	var found bool
	for _, pair := range liveIntlResolvedOptionsNow() {
		if pair[0] == "timeZone" {
			found = true
			if pair[1] != "Asia/Amman" {
				t.Fatalf("resolvedOptions timeZone = %q", pair[1])
			}
		}
	}
	if !found {
		t.Fatal("resolvedOptions has no timeZone")
	}
}

// An exit we have no row for, or a trace with no loc, must leave the default
// in place rather than invent a zone.
func TestApplyExitZoneKeepsDefaultWhenUnknown(t *testing.T) {
	t.Cleanup(liveResetZone)
	for _, trace := range []string{"loc=ZZ\n", "ip=1.2.3.4\n", ""} {
		liveResetZone()
		if liveApplyExitZone(trace) {
			t.Fatalf("trace %q must not change the zone", trace)
		}
		if liveActiveZone.zone != liveIntlTimeZone {
			t.Fatalf("zone drifted to %q", liveActiveZone.zone)
		}
	}
}

// LIVE_TZ_FROM_EXIT=0 pins the old single zone, and LIVE_TZ forces one.
func TestApplyExitZoneRespectsOverrides(t *testing.T) {
	t.Cleanup(liveResetZone)
	liveResetZone()
	t.Setenv("LIVE_TZ_FROM_EXIT", "0")
	if liveApplyExitZone("loc=JO\n") {
		t.Fatal("LIVE_TZ_FROM_EXIT=0 must disable the lookup")
	}
	t.Setenv("LIVE_TZ_FROM_EXIT", "")
	t.Setenv("LIVE_TZ", "IT")
	if !liveApplyExitZone("loc=JO\n") {
		t.Fatal("LIVE_TZ must apply")
	}
	if !strings.HasPrefix(liveActiveZone.zone, "Europe/Rome") {
		t.Fatalf("LIVE_TZ ignored, zone = %q", liveActiveZone.zone)
	}
}

// The coldproxy NL exit, end to end through the trace.
func TestApplyExitZoneNetherlands(t *testing.T) {
	t.Cleanup(liveResetZone)
	liveResetZone()
	if !liveApplyExitZone("ip=2a10:6700::1\ncolo=AMS\nloc=NL\n") {
		t.Fatal("an NL exit must set the zone")
	}
	if liveActiveZone.zone != "Europe/Amsterdam" {
		t.Fatalf("zone = %q", liveActiveZone.zone)
	}
}
