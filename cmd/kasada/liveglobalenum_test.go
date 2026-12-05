package main

import "testing"

// The measured counts are asserted so a transcription slip in the captured
// list fails here instead of shipping a wrong global fingerprint. The numbers
// come from one Chrome evaluation on the live /fp document; see
// liveglobalenumdata.go for the capture.
func TestChromeEnumerableGlobalCountsMatchTheCapture(t *testing.T) {
	if got := len(chromeWindowEnumerableOrder); got != chromeWindowEnumerableCount {
		t.Fatalf("page enumerable globals: got %d, measured %d", got, chromeWindowEnumerableCount)
	}
	iframe := chromeIframeEnumerableOrder()
	if got := len(iframe); got != chromeIframeEnumerableCount {
		t.Fatalf("iframe enumerable globals: got %d, measured %d", got, chromeIframeEnumerableCount)
	}
	if want := chromeWindowEnumerableCount - len(chromeWindowEnumerablePageOnly); len(iframe) != want {
		t.Fatalf("iframe list should be the page list minus %d page-only names: got %d, want %d",
			len(chromeWindowEnumerablePageOnly), len(iframe), want)
	}
}

// Chrome's own measurement reported NOTHING present in the iframe but absent
// from the page, so the derived list must be a strict subsequence of the page
// list with only the three page-only names removed.
func TestIframeEnumerableOrderIsThePageOrderMinusPageOnlyNames(t *testing.T) {
	dropped := map[string]bool{}
	for _, name := range chromeWindowEnumerablePageOnly {
		dropped[name] = true
	}
	iframe := chromeIframeEnumerableOrder()
	at := 0
	for _, name := range chromeWindowEnumerableOrder {
		if dropped[name] {
			continue
		}
		if at >= len(iframe) {
			t.Fatalf("iframe list ran out at page name %q", name)
		}
		if iframe[at] != name {
			t.Fatalf("order diverges at index %d: iframe has %q, page has %q", at, iframe[at], name)
		}
		at++
	}
	if at != len(iframe) {
		t.Fatalf("iframe list has %d trailing names the page list does not", len(iframe)-at)
	}
	for _, name := range chromeWindowEnumerablePageOnly {
		for _, have := range iframe {
			if have == name {
				t.Fatalf("page-only name %q leaked into the iframe list", name)
			}
		}
	}
}

// The stored list is OWN ENUMERABLE order (Object.keys), so it must NOT end
// with the six names `for...in` appends from the prototype chain. This test
// previously asserted the opposite and was right to fail when the list was
// corrected: it had encoded my own-vs-inherited mistake.
//
// MEASURED on real Chrome 155: Object.keys(window) ends at "KPSDK", while
// for...in continues with TEMPORARY and PERSISTENT from Window.prototype and
// addEventListener, dispatchEvent, removeEventListener and when from
// EventTarget.prototype.
func TestStoredOrderIsOwnEnumerableAndExcludesTheInheritedTail(t *testing.T) {
	for _, name := range chromeWindowForInInheritedTail {
		for _, have := range chromeWindowEnumerableOrder {
			if have == name {
				t.Errorf("inherited name %q is in the own-enumerable list; it belongs on a "+
					"prototype, and installing it as an own property makes "+
					"getOwnPropertyNames(window) wrong", name)
			}
		}
		for _, have := range chromeIframeEnumerableOrder() {
			if have == name {
				t.Errorf("inherited name %q is in the iframe own-enumerable list", name)
			}
		}
	}
	// The page's own enumerable list ends at KPSDK, which the /fp page's inline
	// script sets last.
	if last := chromeWindowEnumerableOrder[len(chromeWindowEnumerableOrder)-1]; last != "KPSDK" {
		t.Errorf("page own-enumerable list ends at %q, want \"KPSDK\"", last)
	}
}

// The six inherited names are recorded, so the prototypes that must supply
// them are not forgotten.
func TestInheritedForInTailIsRecorded(t *testing.T) {
	want := map[string]bool{"TEMPORARY": true, "PERSISTENT": true,
		"addEventListener": true, "dispatchEvent": true,
		"removeEventListener": true, "when": true}
	if len(chromeWindowForInInheritedTail) != len(want) {
		t.Fatalf("inherited tail has %d names, measured %d: %v",
			len(chromeWindowForInInheritedTail), len(want), chromeWindowForInInheritedTail)
	}
	for _, name := range chromeWindowForInInheritedTail {
		if !want[name] {
			t.Errorf("unexpected inherited name %q", name)
		}
	}
}
