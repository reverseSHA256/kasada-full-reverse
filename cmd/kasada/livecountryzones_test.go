package main

import (
	"testing"
	"time"
)

// liveZoneForCountry must pick the row whose offset Go's own tzdata agrees
// with at that instant, because 36 of the 115 countries change both name and
// offset across the year. Rome in January is "Central European Standard Time"
// at -60 and in July "Central European Summer Time" at -120.
func TestLiveZoneForCountryFollowsDaylightSaving(t *testing.T) {
	jan := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	jul := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		cc, zone, name string
		minutes        float64
		at             time.Time
	}{
		{"IT", "Europe/Rome", "Central European Standard Time", -60, jan},
		{"IT", "Europe/Rome", "Central European Summer Time", -120, jul},
		// ICU's canonical id is the legacy alias, which is also what Chrome
		// reports and what liveintl.go already measured.
		{"IN", "Asia/Calcutta", "India Standard Time", -330, jan},
		{"IN", "Asia/Calcutta", "India Standard Time", -330, jul},
		{"UA", "Europe/Kiev", "Eastern European Summer Time", -180, jul},
		{"US", "America/New_York", "Eastern Standard Time", 300, jan},
		// Measured, and not a country name: V8 prints a GMT offset here.
		{"JO", "Asia/Amman", "GMT+03:00", -180, jul},
	} {
		zone, name, minutes, ok := liveZoneForCountry(c.cc, c.at)
		if !ok {
			t.Fatalf("%s at %s: not found", c.cc, c.at.Format("Jan"))
		}
		if zone != c.zone || name != c.name || minutes != c.minutes {
			t.Fatalf("%s at %s = (%q, %q, %v), want (%q, %q, %v)",
				c.cc, c.at.Format("Jan"), zone, name, minutes, c.zone, c.name, c.minutes)
		}
	}
	if _, _, _, ok := liveZoneForCountry("ZZ", jan); ok {
		t.Fatal("an unknown country must be reported as unknown, not guessed")
	}
	// Lower case is what some callers have; the trace sends upper.
	if _, _, _, ok := liveZoneForCountry("it", jan); !ok {
		t.Fatal("country code must be case-insensitive")
	}
}

// The zone comes from the SAME exit the solve runs through, read out of the
// Cloudflare trace the chain already fetches.
func TestLiveCountryFromTrace(t *testing.T) {
	trace := "fl=187f27\nh=cloudflare.com\nip=203.0.113.10\nts=1793369042.000\n" +
		"visit_scheme=https\nuag=Mozilla/5.0\ncolo=AMM\nsliver=none\nhttp=http/2\n" +
		"loc=JO\ntls=TLSv1.3\nsni=plaintext\nwarp=off\ngateway=off\nrbi=off\n"
	if got := liveCountryFromTrace(trace); got != "JO" {
		t.Fatalf("country = %q, want JO", got)
	}
	if got := liveCountryFromTrace("ip=1.2.3.4\nloc=\n"); got != "" {
		t.Fatalf("empty loc = %q, want empty", got)
	}
	if got := liveCountryFromTrace("nothing here"); got != "" {
		t.Fatalf("absent loc = %q, want empty", got)
	}
	// A line whose name merely ends in "loc" must not be mistaken for it.
	if got := liveCountryFromTrace("xloc=US\nloc=DE\n"); got != "DE" {
		t.Fatalf("country = %q, want DE", got)
	}
}

// A coldproxy exit in NL (2026-10-30) found the table short: NL had no row, so
// the realm stayed on Asia/Calcutta behind a Dutch IP. These are exits the
// old 115-row table did not cover, with V8's own toString names.
func TestLiveZoneForCountryCoversFormerlyMissingExits(t *testing.T) {
	jan := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	jul := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		cc, zone, name string
		minutes        float64
		at             time.Time
	}{
		{"NL", "Europe/Amsterdam", "Central European Standard Time", -60, jan},
		{"NL", "Europe/Amsterdam", "Central European Summer Time", -120, jul},
		{"BR", "America/Sao_Paulo", "Brasilia Standard Time", 180, jan},
		{"RU", "Europe/Moscow", "Moscow Standard Time", -180, jul},
		{"KR", "Asia/Seoul", "Korean Standard Time", -540, jan},
		{"VE", "America/Caracas", "Venezuela Time", 240, jan},
		{"NZ", "Pacific/Auckland", "New Zealand Daylight Time", -780, jan},
		// toString, not Intl: Intl prints "GMT+01:00" for this zone.
		{"MA", "Africa/Casablanca", "Western European Summer Time", -60, jan},
	} {
		zone, name, minutes, ok := liveZoneForCountry(c.cc, c.at)
		if !ok || zone != c.zone || name != c.name || minutes != c.minutes {
			t.Fatalf("%s at %s = (%q, %q, %v, %v), want (%q, %q, %v)",
				c.cc, c.at.Format("Jan"), zone, name, minutes, ok, c.zone, c.name, c.minutes)
		}
	}
}

// Every row must load from Go's embedded tzdata and agree with one of its own
// two measured offsets on both sample dates. A row that fails here would fall
// through to the GMT+hh:mm fallback name in a live solve.
func TestLiveCountryZonesAgreeWithTzdata(t *testing.T) {
	jan := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	jul := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)
	for cc, row := range liveCountryZones {
		location, err := time.LoadLocation(row.zone)
		if err != nil {
			t.Fatalf("%s: %s does not load: %v", cc, row.zone, err)
		}
		for _, at := range []struct {
			when time.Time
			want int
		}{{jan, row.janMinutes}, {jul, row.julMinutes}} {
			_, east := at.when.In(location).Zone()
			if -east/60 != at.want {
				t.Errorf("%s %s at %s: tzdata %d, row %d", cc, row.zone, at.when.Format("Jan"), -east/60, at.want)
			}
		}
	}
	if len(liveCountryZones) < 240 {
		t.Fatalf("table has %d countries; every current ISO country is expected", len(liveCountryZones))
	}
}
