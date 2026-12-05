package vm

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ISO dates are UTC when they have no time component, and local when a time
// is present without a zone. The SDK's first observed input here is
// 1883-07-15T00:00:00, so the host zone's historical seconds matter.
var liveISODate = regexp.MustCompile(`^([0-9]{4}|[+-][0-9]{6})(?:-([0-9]{2})(?:-([0-9]{2}))?)?(?:T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]+))?)?(Z|[+-][0-9]{2}:[0-9]{2})?)?$`)

func (r *LiveCoreRealm) dateLocation() *time.Location {
	if r.DateLocation != nil {
		return r.DateLocation
	}
	if LiveTimezoneOffsetMinutes != 0 {
		return time.FixedZone("", -int(LiveTimezoneOffsetMinutes*60))
	}
	return time.UTC
}

func (r *LiveCoreRealm) parseISODate(text string) (float64, error) {
	m := liveISODate.FindStringSubmatch(text)
	if m == nil {
		return 0, fmt.Errorf("Date string parsing outside the observed ISO format is not implemented: %q", text)
	}
	invalid := func() (float64, error) { return liveCanonicalNaN(), nil }
	if m[1] == "-000000" || m[4] != "" && (m[2] == "" || m[3] == "") {
		return invalid()
	}
	number := func(index, fallback int) int {
		if m[index] == "" {
			return fallback
		}
		n, _ := strconv.Atoi(m[index])
		return n
	}
	year, month, day := number(1, 0), number(2, 1), number(3, 1)
	hour, minute, second := number(4, 0), number(5, 0), number(6, 0)
	fraction := m[7] + "000"
	ms, _ := strconv.Atoi(fraction[:3])
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second > 59 || hour == 24 && (minute != 0 || second != 0 || ms != 0) {
		return invalid()
	}
	zone := m[8]
	location := time.UTC
	if m[4] != "" && zone == "" {
		location = r.dateLocation()
	} else if zone != "" && zone != "Z" {
		h, _ := strconv.Atoi(zone[1:3])
		min, _ := strconv.Atoi(zone[4:6])
		if h > 23 || min > 59 {
			return invalid()
		}
		offset := (h*60 + min) * 60
		if zone[0] == '-' {
			offset = -offset
		}
		location = time.FixedZone("", offset)
	}
	parsed := time.Date(year, time.Month(month), day, hour, minute, second, ms*1e6, location)
	return liveTimeClip(float64(parsed.UnixMilli())), nil
}

func (r *LiveCoreRealm) dateOffsetSeconds(t float64) int {
	_, offset := time.UnixMilli(int64(t)).In(r.dateLocation()).Zone()
	return offset
}

func (r *LiveCoreRealm) formatDateString(t float64) string {
	if math.IsNaN(t) {
		return "Invalid Date"
	}
	offset := r.dateOffsetSeconds(t)
	local := liveDateString(t + float64(offset)*1000)
	if offset == 0 && r.DateZoneName == "" {
		return local
	}
	sign := "+"
	if offset < 0 {
		sign, offset = "-", -offset
	}
	name := r.DateZoneName
	if name == "" {
		name = r.dateLocation().String()
	}
	return strings.TrimSuffix(local, "GMT+0000 (Coordinated Universal Time)") +
		fmt.Sprintf("GMT%s%02d%02d (%s)", sign, offset/3600, offset/60%60, name)
}
