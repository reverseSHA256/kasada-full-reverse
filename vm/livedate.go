package vm

import (
	"fmt"
	"math"
)

// LiveDateObject is a Date instance: an ordinary object with a [[DateValue]]
// time value in ms since the epoch (NaN for an invalid date).
//
// Observed identically in Node v24.21.0, goja and Frida QJS 17.23.2 with
// TZ=UTC (evidence/2026-10-17/date/original/): TimeClip of numeric and Date
// arguments (fractions truncate toward zero, -0 becomes +0, |t| > 8.64e15 is
// NaN), getTime/valueOf return the time value, getTimezoneOffset is 0 in UTC
// and NaN for an invalid date, non-Date receivers throw TypeError, and
// Date.length is 7. The realm's time zone is a declared input: it defaults to
// UTC, and a host fixture sets LiveTimezoneOffsetMinutes to the zone the device
// actually reports, because the zone is a DEVICE value and does not belong in
// this package.
// String parsing, Date() called as a function and string formatting remain
// explicit unimplemented boundaries.
// LiveTimezoneOffsetMinutes is what Date.prototype.getTimezoneOffset returns,
// in JavaScript's sign convention: minutes to ADD to local time to reach UTC,
// so UTC+5:30 is -330 and UTC-4 is +240. Zero (UTC) is the default, which is
// what the three reference engines were run with (TZ=UTC).
//
// It is a variable rather than a constant because a fingerprint's time zone has
// to agree with the egress IP's geography. A realm claiming UTC behind an
// Indian egress is self-inconsistent, and the program reads the zone twice over
// — here and through Intl.DateTimeFormat().resolvedOptions().timeZone — so the
// two must be set together.
var LiveTimezoneOffsetMinutes = 0.0

type LiveDateObject struct {
	*LiveOrdinaryObject
	Time float64
}

func liveTimeClip(t float64) float64 {
	if math.IsNaN(t) || math.IsInf(t, 0) || math.Abs(t) > 8.64e15 {
		return liveCanonicalNaN()
	}
	return math.Trunc(t) + 0 // + 0 turns -0 into +0
}

// liveMakeDay/liveMakeTime/liveMakeDate follow ECMA-262 21.4.1 for the
// component constructor, evaluated in the declared UTC zone.
func liveMakeTime(h, m, s, ms float64) float64 {
	for _, v := range []float64{h, m, s, ms} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return liveCanonicalNaN()
		}
	}
	return math.Trunc(h)*3.6e6 + math.Trunc(m)*6e4 + math.Trunc(s)*1e3 + math.Trunc(ms)
}

func liveMakeDay(year, month, date float64) float64 {
	for _, v := range []float64{year, month, date} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return liveCanonicalNaN()
		}
	}
	y, m, dt := math.Trunc(year), math.Trunc(month), math.Trunc(date)
	ym := y + math.Floor(m/12)
	mn := math.Mod(m, 12)
	if mn < 0 {
		mn += 12
	}
	if math.Abs(ym) > 400000 {
		return liveCanonicalNaN()
	}
	// Days from the epoch to 1 January of ym (proleptic Gregorian).
	dayFromYear := func(y float64) float64 {
		return 365*(y-1970) + math.Floor((y-1969)/4) - math.Floor((y-1901)/100) + math.Floor((y-1601)/400)
	}
	leap := func(y float64) bool {
		return math.Mod(y, 4) == 0 && (math.Mod(y, 100) != 0 || math.Mod(y, 400) == 0)
	}
	cumulative := []float64{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}
	day := dayFromYear(ym) + cumulative[int(mn)]
	if mn >= 2 && leap(ym) {
		day++
	}
	return day + dt - 1
}

func liveMakeDate(day, time float64) float64 {
	if math.IsNaN(day) || math.IsNaN(time) || math.IsInf(day, 0) || math.IsInf(time, 0) {
		return liveCanonicalNaN()
	}
	return day*8.64e7 + time
}

// liveDateString is V8's Date.prototype.toString in the declared UTC zone.
// Observed (evidence/2026-10-17/date/original/tostring-*): "Www Mmm DD YYYY
// HH:MM:SS GMT+0000 (Coordinated Universal Time)"; years below 0 print as a
// signed 4-digit minimum ("-0001"), years above 9999 print unpadded, and an
// invalid date prints "Invalid Date". goja ends with "(UTC)" and QJS omits the
// zone name; this port follows V8 (the Node oracle and Chrome target).
func liveDateString(t float64) string {
	if math.IsNaN(t) {
		return "Invalid Date"
	}
	day := math.Floor(t / 8.64e7)
	ms := t - day*8.64e7
	weekday := int(math.Mod(day+4, 7))
	if weekday < 0 {
		weekday += 7
	}
	// Civil-from-days (proleptic Gregorian), exact for the TimeClip range.
	z := int64(day) + 719468
	era := z / 146097
	if z < 0 && z%146097 != 0 {
		era = (z - 146096) / 146097
	}
	doe := z - era*146097
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	y := yoe + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d := doy - (153*mp+2)/5 + 1
	m := mp + 3
	if m > 12 {
		m -= 12
	}
	if m <= 2 {
		y++
	}
	seconds := int64(ms / 1000)
	weekdays := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	months := []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
	year := fmt.Sprintf("%04d", y)
	if y < 0 {
		year = fmt.Sprintf("-%04d", -y)
	}
	return fmt.Sprintf("%s %s %02d %s %02d:%02d:%02d GMT+0000 (Coordinated Universal Time)", weekdays[weekday], months[m-1], d, year, seconds/3600, seconds/60%60, seconds%60)
}

func (r *LiveCoreRealm) installDate() error {
	proto, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.Date, err = r.NativeFunction("Date", 7, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, fmt.Errorf("Date called as a function (string formatting) requires a verified Go realm implementation")
	})
	if err != nil {
		return err
	}
	r.Date.construct = func(args []LiveValue) (LiveValue, error) {
		var t float64
		switch len(args) {
		case 0:
			if r.Now == nil {
				return LiveValue{}, fmt.Errorf("new Date() requires an explicit clock host")
			}
			t = r.Now()
		case 1:
			if d, ok := args[0].Object.(*LiveDateObject); ok {
				t = d.Time
				break
			}
			v, err := r.Coercion.ToPrimitive(args[0], "default")
			if err != nil {
				return LiveValue{}, err
			}
			if v.Symbol == nil && v.Primitive.Kind == KindString {
				if t, err = r.parseISODate(v.Primitive.Str); err != nil {
					return LiveValue{}, err
				}
				break
			}
			if t, err = r.Coercion.ToNumber(v); err != nil {
				return LiveValue{}, err
			}
		default:
			n := make([]float64, 7)
			n[2] = 1
			for i := 0; i < len(args) && i < 7; i++ {
				v, err := r.Coercion.ToNumber(args[i])
				if err != nil {
					return LiveValue{}, err
				}
				n[i] = v
			}
			year := n[0]
			if !math.IsNaN(year) {
				if y := math.Trunc(year); y >= 0 && y <= 99 {
					year = 1900 + y
				}
			}
			// Declared UTC zone: local time equals UTC.
			t = liveMakeDate(liveMakeDay(year, n[1], n[2]), liveMakeTime(n[3], n[4], n[5], n[6]))
		}
		object, err := NewLiveOrdinaryObject(LiveValue{Object: proto}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: &LiveDateObject{LiveOrdinaryObject: object, Time: liveTimeClip(t)}}, nil
	}
	if _, err = r.Date.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: proto}}); err != nil {
		return err
	}
	if err = r.define(proto, "constructor", LiveValue{Object: r.Date}); err != nil {
		return err
	}
	thisTime := func(this LiveValue) (float64, error) {
		d, ok := this.Object.(*LiveDateObject)
		if !ok {
			return 0, r.Coercion.typeError("this is not a Date object.")
		}
		return d.Time, nil
	}
	for _, spec := range []struct {
		name string
		body func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"getTime", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			t, err := thisTime(this)
			return LivePrimitive(Number(t)), err
		}},
		{"valueOf", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			t, err := thisTime(this)
			return LivePrimitive(Number(t)), err
		}},
		{"toString", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			d, ok := this.Object.(*LiveDateObject)
			if !ok {
				return LiveValue{}, r.Coercion.typeError("Method Date.prototype.toString called on incompatible receiver " + liveV8ReceiverText(this))
			}
			return LivePrimitive(String(r.formatDateString(d.Time))), nil
		}},
		{"getTimezoneOffset", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			t, err := thisTime(this)
			if err != nil {
				return LiveValue{}, err
			}
			if math.IsNaN(t) {
				return LivePrimitive(Number(liveCanonicalNaN())), nil
			}
			return LivePrimitive(Number(float64(-r.dateOffsetSeconds(t) / 60))), nil
		}},
	} {
		f, err := r.NativeFunction(spec.name, 0, false, spec.body)
		if err != nil {
			return err
		}
		if err = r.define(proto, spec.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	// Date.prototype[Symbol.toPrimitive](hint): "string"/"default" try
	// toString first, "number" tries valueOf first (ECMA-262 21.4.4.45).
	toPrimitive, err := r.NativeFunction("[Symbol.toPrimitive]", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Date.prototype [ @@toPrimitive ] called on non-object")
		}
		hint := liveArgument(args, 0)
		order := []string{}
		switch {
		case hint.Object == nil && hint.Symbol == nil && hint.Primitive.Kind == KindString && (hint.Primitive.Str == "string" || hint.Primitive.Str == "default"):
			order = []string{"toString", "valueOf"}
		case hint.Object == nil && hint.Symbol == nil && hint.Primitive.Kind == KindString && hint.Primitive.Str == "number":
			order = []string{"valueOf", "toString"}
		default:
			return LiveValue{}, r.Coercion.typeError("Invalid hint")
		}
		for _, name := range order {
			method, err := this.Object.Get(LivePrimitive(String(name)))
			if err != nil {
				return LiveValue{}, err
			}
			if !liveIsCallable(method) {
				continue
			}
			result, err := liveInvoke(method, this, nil)
			if err != nil {
				return LiveValue{}, err
			}
			if result.Object == nil {
				return result, nil
			}
		}
		return LiveValue{}, r.Coercion.typeError("Cannot convert object to primitive value")
	})
	if err != nil {
		return err
	}
	if _, err = proto.DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: LiveValue{Object: toPrimitive}, Configurable: true}); err != nil {
		return err
	}
	now, err := r.NativeFunction("now", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
		if r.Now == nil {
			return LiveValue{}, fmt.Errorf("Date.now requires an explicit clock host")
		}
		return LivePrimitive(Number(r.Now())), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Date, "now", LiveValue{Object: now}); err != nil {
		return err
	}
	return r.define(r.Global, "Date", LiveValue{Object: r.Date})
}

// liveV8ReceiverText renders an incompatible receiver as V8 does in
// "called on incompatible receiver" messages. Only the observed plain-object
// form "#<Object>" and primitive forms are established; V8 derives the class
// name from internal map data without a property read.
func liveV8ReceiverText(v LiveValue) string {
	switch {
	case v.Object != nil:
		return "#<Object>"
	case v.Symbol != nil:
		return "Symbol(" + v.Symbol.Description() + ")"
	case v.Primitive.Kind == KindString:
		return v.Primitive.Str
	}
	return toString(v.Primitive)
}
