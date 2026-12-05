package main

// Our realm's values for the APIs the browser boundary trace attributed to
// rows we are missing. Read-only; no network.
import (
	"encoding/json"
	"os"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestBoundaryAttributedValues(t *testing.T) {
	out := os.Getenv("BOUNDARY_VALUES_OUT")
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
	wire := func(v vm.LiveValue) any {
		if v.Object != nil {
			return "object"
		}
		if v.Symbol != nil {
			return "symbol"
		}
		switch v.Primitive.Kind {
		case vm.KindString:
			return v.Primitive.Str
		case vm.KindNumber:
			return v.Primitive.Num
		case vm.KindBoolean:
			return v.Primitive.Bool
		case vm.KindNull:
			return nil
		}
		return "undefined"
	}
	get := func(owner vm.LiveValue, key string) any {
		if owner.Object == nil {
			return "owner-missing"
		}
		v, e := owner.Object.Get(str(key))
		if e != nil {
			return "threw:" + e.Error()
		}
		return wire(v)
	}
	global := vm.LiveValue{Object: r.Global}
	nav, screen := get, get
	_ = nav
	_ = screen
	navValue, _ := r.Global.Get(str("navigator"))
	screenValue, _ := r.Global.Get(str("screen"))
	report := map[string]any{
		"purpose": "Values for the APIs a real-browser boundary trace attributed to missing rows.",
		"window": map[string]any{
			"isSecureContext": get(global, "isSecureContext"),
			"screenX":         get(global, "screenX"),
			"screenY":         get(global, "screenY"),
			"screenLeft":      get(global, "screenLeft"),
			"screenTop":       get(global, "screenTop"),
			"innerWidth":      get(global, "innerWidth"),
			"outerWidth":      get(global, "outerWidth"),
			"innerHeight":     get(global, "innerHeight"),
			"outerHeight":     get(global, "outerHeight"),
		},
		"navigator": map[string]any{
			"cookieEnabled":    get(navValue, "cookieEnabled"),
			"maxTouchPoints":   get(navValue, "maxTouchPoints"),
			"webdriver":        get(navValue, "webdriver"),
			"onLine":           get(navValue, "onLine"),
			"pdfViewerEnabled": get(navValue, "pdfViewerEnabled"),
		},
		"screen": map[string]any{
			"width":       get(screenValue, "width"),
			"height":      get(screenValue, "height"),
			"availWidth":  get(screenValue, "availWidth"),
			"availHeight": get(screenValue, "availHeight"),
			"availLeft":   get(screenValue, "availLeft"),
			"availTop":    get(screenValue, "availTop"),
			"isExtended":  get(screenValue, "isExtended"),
			"colorDepth":  get(screenValue, "colorDepth"),
		},
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(out, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
