package main

// Every element must carry `baseURI`.
//
// READ FROM OPERANDS, not inferred. With the real /fp inline script text
// supplied (LIVE_FP_INLINE_TEXT), the SDK's `csc` check gets far enough to
// inspect that text and then does this, from the run's own trace:
//
//	85515  the inline script text, 250+ chars, is read                 (works)
//	85519  realm["URL"]
//	85522  element["baseURI"] -> UNDEFINED                             (the gap)
//	85524  new URL(undefined) -> "Failed to construct 'URL': Invalid URL"
//	85530  element["baseURI"] -> undefined again
//	85531  undefined["test"] -> TypeError: … reading 'test'
//
// So the `reading 'test'` throw is NOT a missing RegExp, as the shape of the
// message suggests: it is the catch path after `new URL(element.baseURI)`
// failed because `baseURI` is undefined. remaining.md had recorded the
// `Invalid URL` as a consequence of the placeholder MC token; that explanation
// is wrong, and this is the real cause.
//
// `baseURI` is `Node.baseURI` — defined on Node, so EVERY node in a document
// has it, and its value is the document's base URL. The fixture already sets
// it on `document` (livedomfixture.go) with `liveFPPageURL`; elements were
// left without it. The same value is therefore correct here, not a guess: all
// nodes in one document share one base URL.
import (
	"strings"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestFixtureElementsCarryBaseURI(t *testing.T) {
	realm, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	// The third argument is the parent-realm window the fixture links to; the
	// realm's own global is the self-parent shape used elsewhere.
	if err = installBootstrapDOMFixture(realm, func(string, []vm.LiveValue) {},
		vm.LiveValue{Object: realm.Global}); err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }

	document, err := realm.Global.Get(str("document"))
	if err != nil {
		t.Fatal(err)
	}
	if document.Object == nil {
		t.Fatal("the realm has no document")
	}
	// The document's own baseURI is the reference value; elements must agree
	// with it, because one document has one base URL.
	documentBase, err := document.Object.Get(str("baseURI"))
	if err != nil {
		t.Fatal(err)
	}
	if documentBase.Primitive.Str == "" {
		t.Fatal("document.baseURI is empty; this test's reference value is gone")
	}

	createElement, err := document.Object.Get(str("createElement"))
	if err != nil {
		t.Fatal(err)
	}
	callable, ok := createElement.Object.(vm.LiveCallable)
	if !ok {
		t.Fatal("document.createElement is not callable")
	}
	// Several tags, because baseURI belongs to Node and is not per-tag.
	for _, tag := range []string{"script", "div", "iframe", "canvas"} {
		created, err := callable.Call(document, []vm.LiveValue{str(tag)})
		if err != nil {
			t.Fatalf("createElement(%q): %v", tag, err)
		}
		if created.Object == nil {
			t.Fatalf("createElement(%q) returned no object", tag)
		}
		base, err := created.Object.Get(str("baseURI"))
		if err != nil {
			t.Fatal(err)
		}
		if base.Object != nil || base.Primitive.Kind != vm.KindString {
			t.Errorf("<%s>.baseURI is %v, want a string; an undefined read is what made "+
				"new URL(element.baseURI) throw", tag, base)
			continue
		}
		if base.Primitive.Str != documentBase.Primitive.Str {
			t.Errorf("<%s>.baseURI is %q, want the document's %q",
				tag, base.Primitive.Str, documentBase.Primitive.Str)
		}
		// It must be usable as a URL base, which is the operation that threw.
		if !strings.HasPrefix(base.Primitive.Str, "https://") {
			t.Errorf("<%s>.baseURI %q is not an absolute URL, so new URL(…) would still fail",
				tag, base.Primitive.Str)
		}
	}
}
