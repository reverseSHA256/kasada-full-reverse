package main

// Which globals does Chrome define that our realm leaves undefined?
//
// The real browser's /tl body carries TWO error rows, both the expected
// `Function.prototype.toString requires that 'this' be a Function`. Ours
// carries THIRTY, of which twenty-eight are spurious — and sixteen of those
// are the same message:
//
//	Cannot read properties of undefined (reading '<28 random letters>')
//
// "Cannot read properties of undefined" means the RECEIVER was undefined, not
// that the property was missing: reading an absent property off a real object
// yields undefined silently. A 28-letter random key read back off a list of
// host objects is a tamper check — a Proxy answering every key is detectable
// that way — and it throws for us only where our realm has no object to read.
// Four more rows read `.prototype` and one each `.toString`, `.length` and
// `.name` off undefined, which is what iterating CONSTRUCTORS looks like.
//
// So the hypothesis this test settles is: our realm leaves a set of Chrome
// globals undefined, and the program walks them. This is read-only and makes
// no network request.
import (
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestUndefinedChromeGlobals20261021(t *testing.T) {
	out := os.Getenv("UNDEFINED_GLOBALS_OUT")
	if out == "" {
		t.Skip("explicit private output path required")
	}
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installLive904Fixtures(r); err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	missing, undefinedValued, callableWithoutPrototype := []string{}, []string{}, []string{}
	for _, name := range chromeWindowOwnOrder {
		_, found, err := r.Global.OwnProperty(str(name))
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			missing = append(missing, name)
			continue
		}
		value, err := r.Global.Get(str(name))
		if err != nil {
			// A getter that throws is its own defect and is reported as one
			// rather than being counted as present.
			undefinedValued = append(undefinedValued, name+" (get threw: "+err.Error()+")")
			continue
		}
		if value.Object == nil && value.Symbol == nil &&
			value.Primitive.Kind == vm.KindUndefined {
			undefinedValued = append(undefinedValued, name)
			continue
		}
		// A constructor the program can reach but whose `.prototype` is
		// undefined reproduces the four `reading 'prototype'` rows.
		if value.Object != nil {
			if _, ok := value.Object.(vm.LiveCallable); ok {
				prototype, perr := value.Object.Get(str("prototype"))
				if perr != nil || (prototype.Object == nil && prototype.Symbol == nil &&
					prototype.Primitive.Kind == vm.KindUndefined) {
					callableWithoutPrototype = append(callableWithoutPrototype, name)
				}
			}
		}
	}
	sort.Strings(missing)
	sort.Strings(undefinedValued)
	sort.Strings(callableWithoutPrototype)
	report := map[string]any{
		"purpose": "Locate the receivers behind the 16 `Cannot read properties of undefined` rows: " +
			"Chrome globals our realm leaves absent or undefined.",
		"chrome_global_names_checked":   len(chromeWindowOwnOrder),
		"absent_from_our_global":        missing,
		"present_but_undefined_valued":  undefinedValued,
		"callable_without_prototype":    callableWithoutPrototype,
		"absent_count":                  len(missing),
		"undefined_count":               len(undefinedValued),
		"callable_without_prototype_ct": len(callableWithoutPrototype),
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(out, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("checked %d Chrome globals: %d absent, %d undefined-valued, %d callable without prototype",
		len(chromeWindowOwnOrder), len(missing), len(undefinedValued), len(callableWithoutPrototype))
}
