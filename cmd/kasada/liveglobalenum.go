package main

// Enumerable global alignment.
//
// The SDK's `ltk` check reads each realm's `for...in` global list, and our
// second realm answered with ten fixture-order names where Chrome's iframe
// answers with 242 (§2.3 in remaining.md). This aligns a realm's ENUMERABLE
// own globals to a measured Chrome list, in order.
//
// It is deliberately surgical:
//
//   - A name in the list that the realm lacks is installed as an
//     existence-only stub, enumerable, the same device the page realm's window
//     surface already uses. It is a declared placeholder, NOT a working API,
//     and calling it is a boundary the step comparison will expose rather than
//     a silent wrong answer.
//   - A name in the list that the realm already has keeps its value,
//     writability and configurability, and keeps being an accessor if it is
//     one. Only its POSITION changes.
//   - An enumerable own name NOT in the list is made non-enumerable rather
//     than deleted, so fixture plumbing stays reachable while disappearing
//     from `for...in`. Chrome itself keeps URL, XMLHttpRequest and Worker
//     non-enumerable, so this is the same shape, not a trick.
//
// Ordinary objects enumerate in insertion order, so the ordering is done by
// deleting and redefining each listed name in sequence.
import (
	"fmt"
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveIframeEnumerableAlign is the second realm's alignment result, reported
// by a run so its global fingerprint surface is visible rather than inferred.
var liveIframeEnumerableAlign *liveEnumerableAlignReport

// liveWindowLockAfterAlign records, per global name, whether Chrome's captured
// descriptor is NON-configurable. The window surface installs every name
// configurable so the alignment passes can position it, and
// lockLiveWindowNonConfigurable then restores the captured flag. Order first,
// lock last; see the comment at the install site.
var liveWindowLockAfterAlign = map[string]bool{}

// lockLiveWindowNonConfigurable restores Chrome's non-configurable descriptors
// after every ordering pass has run. It MUST be the last thing to touch the
// global, because nothing can reposition a property afterwards.
func lockLiveWindowNonConfigurable(r *vm.LiveCoreRealm) ([]string, error) {
	locked := []string{}
	names := make([]string, 0, len(liveWindowLockAfterAlign))
	for name, lock := range liveWindowLockAfterAlign {
		if lock {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		key := vm.LivePrimitive(vm.String(name))
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if !present || !property.Configurable {
			continue
		}
		sealed := property
		sealed.Configurable = false
		if _, err = r.Global.DefineOwnProperty(key, sealed); err != nil {
			return nil, err
		}
		locked = append(locked, name)
	}
	return locked, nil
}

// chromeIframeAbsentNames are globals the second realm's declared inventory
// has but Chrome's iframe does not.
//
// The inventory in live904cleanrealmdata.go is generated from NODE's realm
// facility — its own header says so — and Node is not the target. The SDK
// caught the difference: its `sab` check reported `{"w":0,"i":1}`, meaning
// SharedArrayBuffer was absent from the page realm and PRESENT in the second
// one. MEASURED in Chrome on the live /fp page with a fresh same-origin
// iframe: `typeof SharedArrayBuffer` is "undefined" in BOTH realms and neither
// has it as an own property, because the page is not cross-origin isolated
// (`crossOriginIsolated` is false in both). WebAssembly and Proxy ARE present
// in both, so this is not a blanket difference.
//
// A realm exposing SharedArrayBuffer where its own page does not is a
// difference no browser produces. Removing it is a correction toward the
// measured target, not a trick.
var chromeIframeAbsentNames = []string{"SharedArrayBuffer"}

// removeChromeAbsentRealmNames drops those names from a realm's global.
func removeChromeAbsentRealmNames(r *vm.LiveCoreRealm) ([]string, error) {
	removed := []string{}
	for _, name := range chromeIframeAbsentNames {
		key := vm.LivePrimitive(vm.String(name))
		_, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if !present {
			continue
		}
		deleted, err := r.Global.Delete(key)
		if err != nil {
			return nil, err
		}
		if deleted {
			removed = append(removed, name)
		}
	}
	return removed, nil
}

// liveEnumerableAlignReport says exactly what was changed, so a run reports
// its own fingerprint surface instead of leaving it to be inferred.
type liveEnumerableAlignReport struct {
	Realm        string         `json:"realm"`
	Expected     int            `json:"expected"`
	Stubbed      []string       `json:"stubbed_missing_names"`
	StubKinds    map[string]int `json:"stub_kinds"`
	Frames       int            `json:"window_length_frames"`
	Hidden       []string       `json:"made_non_enumerable"`
	Undeletable  []string       `json:"undeletable"`
	FinalOrder   []string       `json:"final_enumerable_order"`
	MatchesChrom bool           `json:"matches_chrome_order"`
	Limitation   string         `json:"limitation"`
}

// liveEnumerableStubValue decides what a missing name holds. Measured values
// come first, then the self/parent references, then the bar-prop objects, then
// `null` for every `on*` handler (which is what a real window carries), and
// only otherwise `undefined`.
func liveEnumerableStubValue(r *vm.LiveCoreRealm, name string, parent vm.LiveValue) (vm.LiveValue, string, error) {
	if value, ok := chromeIframeGlobalValues[name]; ok {
		switch typed := value.(type) {
		case float64:
			return vm.LivePrimitive(vm.Number(typed)), "measured", nil
		case bool:
			return vm.LivePrimitive(vm.Bool(typed)), "measured", nil
		case string:
			return vm.LivePrimitive(vm.String(typed)), "measured", nil
		}
	}
	for _, self := range chromeIframeSelfReferences {
		if name == self {
			return vm.LiveValue{Object: r.Global}, "self-reference", nil
		}
	}
	if parent.Object != nil {
		for _, up := range chromeIframeParentReferences {
			if name == up {
				return parent, "parent-reference", nil
			}
		}
	}
	// A digit-only global is an INDEXED FRAME. Chrome's /fp page enumerates "0"
	// and "1" for its two iframes, each a Window. Pointing them at the second
	// realm's global is closer to a browser than undefined, and the count being
	// right is what the enumerable list exposes.
	if liveAllDigits(name) {
		if parent.Object != nil {
			return parent, "frame-reference", nil
		}
		return vm.LiveValue{Object: r.Global}, "frame-reference", nil
	}
	for _, bar := range chromeIframeBarProps {
		if name == bar {
			object, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, "", err
			}
			return vm.LiveValue{Object: object}, "object", nil
		}
	}
	// Every on* handler on a real window is null, so typeof is "object".
	if len(name) > 2 && name[0] == 'o' && name[1] == 'n' {
		return vm.LivePrimitive(vm.Null()), "null-handler", nil
	}
	return vm.LivePrimitive(vm.Undefined()), "undefined", nil
}

// alignLiveRealmEnumerableGlobals aligns one realm's enumerable own globals to
// order. parent is the page realm's global, used for top/parent; pass a zero
// value to leave those as ordinary stubs.
func alignLiveRealmEnumerableGlobals(r *vm.LiveCoreRealm, realm string, order []string, parent vm.LiveValue) (*liveEnumerableAlignReport, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	out := &liveEnumerableAlignReport{Realm: realm, Expected: len(order),
		Stubbed: []string{}, StubKinds: map[string]int{}, Hidden: []string{}, Undeletable: []string{},
		Limitation: "Names the realm lacked are existence-only stubs holding undefined: " +
			"present and enumerable, not working APIs. Names not in the measured list are " +
			"made non-enumerable, not deleted, so fixture plumbing stays reachable.",
	}
	wanted := map[string]bool{}
	for _, name := range order {
		wanted[name] = true
	}
	// Anything enumerable that Chrome does not enumerate drops out of for..in.
	keys, err := r.Global.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.Symbol != nil || key.Object != nil {
			continue
		}
		name := key.Primitive.Str
		if wanted[name] {
			continue
		}
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if !present || !property.Enumerable {
			continue
		}
		if !property.Configurable {
			out.Undeletable = append(out.Undeletable, name)
			continue
		}
		hidden := property
		hidden.Enumerable = false
		if _, err = r.Global.DefineOwnProperty(key, hidden); err != nil {
			return nil, err
		}
		out.Hidden = append(out.Hidden, name)
	}
	// Then each listed name, in order, so insertion order IS Chrome's order.
	for _, name := range order {
		key := str(name)
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if !present {
			value, kind, err := liveEnumerableStubValue(r, name, parent)
			if err != nil {
				return nil, err
			}
			if _, err = r.Global.DefineOwnProperty(key, vm.LiveProperty{
				Value: value, Writable: true,
				Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
			out.Stubbed = append(out.Stubbed, name+":"+kind)
			out.StubKinds[kind]++
			continue
		}
		if !property.Configurable {
			// Already in place and unmovable; its position is whatever it is.
			out.Undeletable = append(out.Undeletable, name)
			continue
		}
		deleted, err := r.Global.Delete(key)
		if err != nil {
			return nil, err
		}
		if !deleted {
			out.Undeletable = append(out.Undeletable, name)
			continue
		}
		restored := vm.LiveProperty{Value: property.Value, Writable: property.Writable,
			Enumerable: true, Configurable: property.Configurable}
		if property.Accessor {
			// Reinstated by handle, so nothing is invoked while reordering.
			restored = vm.LiveProperty{Accessor: true, Getter: property.Getter,
				Setter: property.Setter, Enumerable: true, Configurable: property.Configurable}
		}
		if _, err = r.Global.DefineOwnProperty(key, restored); err != nil {
			return nil, err
		}
	}
	// window.length must agree with the indexed frames just installed.
	if out.Frames, err = setLiveRealmFrameCount(r, order); err != nil {
		return nil, err
	}
	if out.FinalOrder, err = liveRealmEnumerableGlobals(r); err != nil {
		return nil, err
	}
	out.MatchesChrom = len(out.FinalOrder) == len(order)
	if out.MatchesChrom {
		for i := range order {
			if out.FinalOrder[i] != order[i] {
				out.MatchesChrom = false
				break
			}
		}
	}
	return out, nil
}

// liveAllDigits reports whether a global's name is an array index, which on a
// window means an indexed frame.
func liveAllDigits(name string) bool {
	if name == "" {
		return false
	}
	for _, unit := range name {
		if unit < '0' || unit > '9' {
			return false
		}
	}
	return true
}

// setLiveRealmFrameCount makes `window.length` agree with the realm's indexed
// child frames.
//
// MEASURED on the live /fp page in real Chrome 155: `window.length` is **2**,
// `window.frames.length` is 2, the indexed frame globals are "0" and "1",
// `document.getElementsByTagName("iframe").length` is 2, `window[0] ===
// window.frames[0]`, and the descriptor is `getter+setter`, enumerable and
// configurable. So `length` IS the child-frame count and tracks the indexed
// globals exactly.
//
// Ours was 0, taken from `chromeIframeGlobalValues` and applied to BOTH realms
// — right for a childless iframe, wrong for the page. The consequence was the
// remaining blocker: the collector at step 375,520 reads `window.length` and
// then takes an **abrupt return**, so with a count of 0 its loop over frames
// does nothing, the collector never resolves, and the aggregate it belongs to
// cannot settle (remaining.md §2.11).
//
// The count is derived from the indexed globals actually present rather than
// hardcoded, so `length` and the frame list cannot disagree — which is the
// invariant a check would test. The number itself is timing-dependent in a
// browser (it is however many iframes the SDK has created), so agreement
// matters more than any particular value.
func setLiveRealmFrameCount(r *vm.LiveCoreRealm, order []string) (int, error) {
	frames := 0
	for _, name := range order {
		if !liveAllDigits(name) {
			continue
		}
		if _, present, err := r.Global.OwnProperty(vm.LivePrimitive(vm.String(name))); err != nil {
			return 0, err
		} else if present {
			frames++
		}
	}
	key := vm.LivePrimitive(vm.String("length"))
	getter, err := r.NativeFunction("get", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LivePrimitive(vm.Number(float64(frames))), nil
	})
	if err != nil {
		return 0, err
	}
	setter, err := r.NativeFunction("set", 1, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		// [Replaceable]-like: Chrome exposes a setter here and ignores writes
		// to the frame count.
		return vm.LivePrimitive(vm.Undefined()), nil
	})
	if err != nil {
		return 0, err
	}
	property, present, err := r.Global.OwnProperty(key)
	if err != nil {
		return 0, err
	}
	if present && !property.Configurable {
		return frames, fmt.Errorf("window.length is non-configurable, so the frame count " +
			"cannot be corrected; it must be installed configurable and locked later")
	}
	if _, err = r.Global.DefineOwnProperty(key, vm.LiveProperty{Accessor: true,
		Getter: vm.LiveValue{Object: getter}, Setter: vm.LiveValue{Object: setter},
		Enumerable: true, Configurable: true}); err != nil {
		return 0, err
	}
	return frames, nil
}

// liveRealmEnumerableGlobals is the realm's `for...in` order over own
// properties, which is what the SDK's ltk check reads.
func liveRealmEnumerableGlobals(r *vm.LiveCoreRealm) ([]string, error) {
	keys, err := r.Global.OrdinaryOwnKeys()
	if err != nil {
		return nil, fmt.Errorf("enumerable globals: %w", err)
	}
	names := []string{}
	for _, key := range keys {
		if key.Symbol != nil || key.Object != nil {
			continue
		}
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if present && property.Enumerable {
			names = append(names, key.Primitive.Str)
		}
	}
	return names, nil
}
