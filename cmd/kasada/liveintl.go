package main

// Intl.DateTimeFormat, and the realm's time zone.
//
// Reversed need, not completeness. `Intl` was installed by the global
// inventory as an EMPTY ordinary object carrying only a Symbol.toStringTag
// (live904globalsinstall.go, kind "object"), so `Intl.DateTimeFormat` was
// undefined and the program's locale/zone probe answered nothing.
//
// The captured live /tl plaintext shows exactly what that probe reads. Row 352
// of the 455-row body is a flattened resolvedOptions():
//
//	[["locale,en-GB", "calendar,gregory", "numberingSystem,latn",
//	  "timeZone,Asia/Calcutta", "year,numeric", "month,2-digit", "day,2-digit"]]
//
// Those seven entries, in that order, are what `new Intl.DateTimeFormat()`
// returns on THIS machine, and `en-GB` already agrees with liveChromeLanguage.
// The 2-digit month and day are not an option the program passed: they are
// en-GB's own default short-date resolution, which is why they appear with a
// numeric year.
//
// The constants below come from the captured Chrome options and corresponding
// Date offset on this machine. Both places the program reads the zone are set:
// here, and vm.LiveTimezoneOffsetMinutes for getTimezoneOffset.
//
// Catmouse's third-party solver documentation separately requires timezone
// inputs and warns about geo inconsistencies. That is not Kasada vendor
// documentation: its fail-closed API input gate does not establish the SSO
// edge's rejection conditions. No server-acceptance claim follows from these
// measured locale fields alone.

import (
	"fmt"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveIntlResolvedOptionsNow is the measured resolvedOptions() of a default
// DateTimeFormat on this device, in the captured order. Keyed as a slice of
// pairs rather than a map because the program flattens it in order and a map
// would not preserve that.
// liveIntlResolvedOptionsNow is a function, not a var, because the zone now
// follows the solve's exit (livezonefromexit.go) and the captured order must
// still be rebuilt around whatever zone is active.
func liveIntlResolvedOptionsNow() [][2]string {
	return [][2]string{
		{"locale", liveIntlLocale},
		{"calendar", "gregory"},
		{"numberingSystem", "latn"},
		{"timeZone", liveActiveZone.zone},
		{"year", "numeric"},
		{"month", liveIntlDayMonth},
		{"day", liveIntlDayMonth},
	}
}

// The Intl locale of the session's device and what follows from it. en-GB
// (the Mac, and the phone) resolves short dates to 2-digit day/month and the
// 23-hour cycle; en-US (the Windows PC, Edge rows 30 and 309) resolves them
// to numeric and h12. liveSetIntlLocale changes all of them together.
var (
	liveIntlLocale    = liveChromeLanguage
	liveIntlDayMonth  = "2-digit"
	liveIntlHourCycle = "h23"
)

// liveSetIntlLocale switches every Intl table to a locale. Only the two
// measured locales are known; anything else is refused rather than guessed.
func liveSetIntlLocale(locale string) {
	switch locale {
	case "en-GB":
		liveIntlLocale, liveIntlDayMonth, liveIntlHourCycle = locale, "2-digit", "h23"
	case "en-US":
		liveIntlLocale, liveIntlDayMonth, liveIntlHourCycle = locale, "numeric", "h12"
	default:
		panic("unmeasured Intl locale " + locale)
	}
	for _, table := range []*[][2]string{&liveIntlNumberFormatOptions, &liveIntlCollatorOptions, &liveIntlPluralRulesOptions} {
		for i, pair := range *table {
			if pair[0] == "locale" {
				(*table)[i][1] = locale
			}
		}
	}
}

// liveIntlTimeZone is the IANA zone this device reports. Chrome reports the
// legacy alias "Asia/Calcutta" rather than "Asia/Kolkata", which is what the
// captured body contains, so the alias is kept exactly as measured.
const liveIntlTimeZone = "Asia/Calcutta"

// liveIntlTimeZoneOffsetMinutes is the same zone in getTimezoneOffset's sign
// convention: Asia/Calcutta is UTC+5:30, so local time needs -330 minutes
// added to reach UTC. It has no daylight saving, so one value is correct all
// year.
const liveIntlTimeZoneOffsetMinutes = -330.0

// installLiveIntl defines DateTimeFormat on the existing Intl object and sets
// the realm's time zone to match it.
//
// It adds to the inventory's Intl rather than replacing it, so the object
// identity, its toStringTag and its descriptor flags all stay as the inventory
// declared them.
func installLiveIntl(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	vm.LiveTimezoneOffsetMinutes = liveActiveZone.offsetMinutes
	var zoneErr error
	r.DateLocation, zoneErr = time.LoadLocation(liveActiveZone.zone)
	if zoneErr != nil {
		return zoneErr
	}
	r.DateZoneName = liveActiveZone.name

	intlValue, err := r.Global.Get(str("Intl"))
	if err != nil {
		return err
	}
	// Accept any object that can take an own property. On the PAGE realm Intl
	// is the global inventory's ordinary-object stub; on the CLEAN realm it is
	// the core realm's own Intl, a different concrete type. Asserting
	// *LiveOrdinaryObject worked for the page realm and failed for the clean
	// one, so the capability is what is checked, not the type.
	if intlValue.Object == nil {
		// Intl does not exist on this realm YET. On the clean (iframe) realm the
		// globals are declared later by alignLive904CleanRealm, so this
		// installer can run before Intl is there. Skipping leaves that realm
		// with whatever the alignment declares, which is the behaviour it had
		// before; it does not silently fabricate a global out of order, because
		// global insertion order is itself observable
		// (getOwnPropertyNames(globalThis)) and inserting Intl early would
		// change it.
		//
		// Recorded as a known gap rather than papered over: the clean realm's
		// Intl is then the inventory's empty stub, so
		// Intl.DateTimeFormat is undefined there. Closing it properly means
		// running this installer after the alignment, which is a separate
		// ordering change.
		record("Intl.absent-at-install", nil)
		return nil
	}
	intl, ok := intlValue.Object.(vm.LiveOwnPropertyObject)
	if !ok {
		return fmt.Errorf("Intl cannot take an own property (%T)", intlValue.Object)
	}

	// Chrome's Intl.DateTimeFormat.prototype carries the instance methods, and
	// resolvedOptions is read off the instance, so the prototype is where it
	// goes.
	prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	resolved, err := r.NativeFunction("resolvedOptions", 0, false,
		func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			record("Intl.DateTimeFormat.resolvedOptions", nil)
			options, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			// The four locale fields first, in Chrome's order.
			for _, pair := range liveIntlResolvedOptionsNow()[:4] {
				if err = options.Set(str(pair[0]), str(pair[1])); err != nil {
					return vm.LiveValue{}, err
				}
			}
			// hourCycle and hour12 appear ONLY when a time field was
			// requested. The captured live plaintext proves both halves of
			// that: row 352 is a default (date-only) resolvedOptions with
			// exactly seven fields and NO hourCycle, while row 147 carries
			// "h23" — so a second format, built with hour options, is also
			// queried. en-GB resolves to the 23-hour cycle, which is what
			// "h23" is, and hour12 is correspondingly false.
			if liveIntlWantsTime(r, this) {
				if err = options.Set(str("hourCycle"), str(liveIntlHourCycle)); err != nil {
					return vm.LiveValue{}, err
				}
				if err = options.Set(str("hour12"), vm.LivePrimitive(vm.Bool(liveIntlHourCycle == "h12"))); err != nil {
					return vm.LiveValue{}, err
				}
			}
			// Then the date fields, as en-GB resolves them.
			for _, pair := range liveIntlResolvedOptionsNow()[4:] {
				if err = options.Set(str(pair[0]), str(pair[1])); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: options}, nil
		})
	if err != nil {
		return err
	}
	// Chrome's prototype methods are writable, non-enumerable and configurable.
	if _, err = prototype.DefineOwnProperty(str("resolvedOptions"),
		vm.LiveProperty{Value: vm.LiveValue{Object: resolved}, Writable: true, Configurable: true}); err != nil {
		return err
	}

	// new Intl.DateTimeFormat() and Intl.DateTimeFormat() both produce an
	// instance; the constructor is callable either way in every browser.
	constructor, err := r.NativeFunction("DateTimeFormat", 0, true,
		func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record("Intl.DateTimeFormat", nil)
			instance, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: prototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			// The options argument is kept so resolvedOptions can answer the
			// shape that was asked for rather than one fixed shape. Held under
			// a symbol-free internal name on the instance, which is not
			// enumerable so it does not show up in a census of the object.
			if len(a) > 1 && a[1].Object != nil {
				if _, err = instance.DefineOwnProperty(str(liveIntlOptionsSlot),
					vm.LiveProperty{Value: a[1], Writable: true}); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: instance}, nil
		})
	if err != nil {
		return err
	}
	if _, err = constructor.DefineOwnProperty(str("prototype"),
		vm.LiveProperty{Value: vm.LiveValue{Object: prototype}}); err != nil {
		return err
	}
	if _, err = prototype.DefineOwnProperty(str("constructor"),
		vm.LiveProperty{Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	_, err = intl.DefineOwnProperty(str("DateTimeFormat"),
		vm.LiveProperty{Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true})
	return err
}

// liveIntlOptionsSlot is where a DateTimeFormat keeps the options it was
// constructed with. Non-enumerable, so an object census does not see it.
const liveIntlOptionsSlot = "__liveIntlOptions"

// liveIntlWantsTime reports whether this format was asked for a time field.
// Chrome includes hourCycle and hour12 in resolvedOptions only then, which is
// why the captured default resolvedOptions has neither.
func liveIntlWantsTime(r *vm.LiveCoreRealm, this vm.LiveValue) bool {
	if this.Object == nil {
		return false
	}
	stored, err := this.Object.Get(vm.LivePrimitive(vm.String(liveIntlOptionsSlot)))
	if err != nil || stored.Object == nil {
		return false
	}
	for _, name := range []string{"hour", "minute", "second", "timeStyle", "hour12", "hourCycle", "dateStyle"} {
		value, e := stored.Object.Get(vm.LivePrimitive(vm.String(name)))
		if e != nil {
			continue
		}
		if value.Object != nil || value.Primitive.Kind != vm.KindUndefined {
			if name == "dateStyle" {
				continue
			}
			return true
		}
	}
	return false
}
