package main

// Choosing the realm's time zone from the exit the solve runs through.
//
// The Cloudflare trace the chain already fetches (liveCloudflareTraceURL) is on
// the critical path before the VM runs and carries loc=<country>, so the exit's
// country is known without an extra request. liveCountryZones turns it into
// V8's own zone id, long name and offset.

import (
	"os"
	"strconv"
	"strings"
	"time"

	// The child may run where the system tzdata is absent; the embedded copy
	// makes LoadLocation deterministic rather than host-dependent.
	_ "time/tzdata"
)

// liveCountryFromTrace reads loc= out of a Cloudflare trace body. It returns ""
// when the line is absent or empty, which leaves the caller on its default.
func liveCountryFromTrace(trace string) string {
	return strings.ToUpper(liveTraceValue(trace, "loc"))
}

// liveTraceValue reads one key=value line out of a Cloudflare trace body.
func liveTraceValue(trace, key string) string {
	for _, line := range strings.Split(trace, "\n") {
		if name, value, found := strings.Cut(strings.TrimSpace(line), "="); found && name == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// liveZoneForCountry gives the zone id, V8's long zone name and
// getTimezoneOffset's value for a country at an instant. The two measured rows
// are both candidates and Go's own tzdata decides which is in force, so
// daylight saving is read rather than inferred. ok is false for a country the
// table does not cover, and the caller must then keep its default rather than
// invent a zone.
func liveZoneForCountry(country string, at time.Time) (zone, name string, offsetMinutes float64, ok bool) {
	row, found := liveCountryZones[strings.ToUpper(strings.TrimSpace(country))]
	if !found {
		return "", "", 0, false
	}
	location, err := time.LoadLocation(row.zone)
	if err != nil {
		return "", "", 0, false
	}
	// getTimezoneOffset counts minutes to ADD to local time to reach UTC, the
	// opposite sign to tzdata's seconds east of UTC.
	_, east := at.In(location).Zone()
	minutes := -east / 60
	switch minutes {
	case row.janMinutes:
		return row.zone, row.janName, float64(minutes), true
	case row.julMinutes:
		return row.zone, row.julName, float64(minutes), true
	}
	// tzdata moved a zone since the names were measured. V8 renders a zone it
	// has no name for as a GMT offset (measured: Asia/Amman), which is the only
	// form that stays coherent with the offset we are about to report.
	return row.zone, liveGMTZoneName(minutes), float64(minutes), true
}

// liveGMTZoneName is V8's fallback rendering, "GMT+03:00" / "GMT-04:30", built
// from getTimezoneOffset's sign convention. UTC itself prints "GMT".
func liveGMTZoneName(offsetMinutes int) string {
	if offsetMinutes == 0 {
		return "GMT"
	}
	sign, east := "+", -offsetMinutes
	if east < 0 {
		sign, east = "-", -east
	}
	hours, minutes := east/60, east%60
	return "GMT" + sign + pad2(hours) + ":" + pad2(minutes)
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

// liveActiveZone is the zone the realm reports. It starts as the single
// measured device zone (liveintl.go) and liveApplyExitZone moves it to the
// exit's zone for the solve.
var liveActiveZone = struct {
	zone, name    string
	offsetMinutes float64
}{liveIntlTimeZone, "India Standard Time", liveIntlTimeZoneOffsetMinutes}

// liveApplyExitZone points the realm's zone at the country the solve's own
// exit reports, and says whether it moved. An unknown country leaves the
// default alone: inventing a zone would be worse than a known-coherent one.
//
// LIVE_TZ=<country or IANA zone> forces one. LIVE_TZ_FROM_EXIT=0 keeps the
// single device zone, which is what every run before 2026-10-30 did.
func liveApplyExitZone(trace string) bool {
	if os.Getenv("LIVE_TZ_FROM_EXIT") == "0" {
		return false
	}
	country := liveCountryFromTrace(trace)
	if forced := strings.TrimSpace(os.Getenv("LIVE_TZ")); forced != "" {
		country = forced
		// A zone name the table knows gets that row, so the long name is the
		// one V8 prints (api POST /solve `tz`). Codes are tried in order so
		// the pick does not depend on map order.
		if strings.Contains(forced, "/") {
			match := ""
			for code, row := range liveCountryZones {
				if row.zone == forced && (match == "" || code < match) {
					match = code
				}
			}
			if match != "" {
				country = match
			}
		}
	}
	if country == "" {
		return false
	}
	zone, name, minutes, ok := liveZoneForCountry(country, time.Now())
	if !ok {
		// LIVE_TZ may name the zone itself rather than a country.
		if location, err := time.LoadLocation(country); err == nil {
			_, east := time.Now().In(location).Zone()
			liveActiveZone.zone = country
			liveActiveZone.offsetMinutes = float64(-east / 60)
			liveActiveZone.name = liveGMTZoneName(-east / 60)
			return true
		}
		return false
	}
	liveActiveZone.zone, liveActiveZone.name, liveActiveZone.offsetMinutes = zone, name, minutes
	return true
}

// liveResetZone restores the default, for tests and for a run that must stay
// on the one measured device zone.
func liveResetZone() {
	liveActiveZone.zone = liveIntlTimeZone
	liveActiveZone.name = "India Standard Time"
	liveActiveZone.offsetMinutes = liveIntlTimeZoneOffsetMinutes
}
