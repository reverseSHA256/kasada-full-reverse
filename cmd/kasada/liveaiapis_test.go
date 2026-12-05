package main

import "testing"

// The on-device AI constructors were existence-only stubs, and that stub is
// what stopped the run.
//
// Read from operands (remaining.md §2.31d): at step 34,798 the program tests
// `"Summarizer" in window` — TRUE, because the measured Chrome global list
// contains it and the aligner stubs every name the realm lacks. At 34,808 it
// reads `window.Summarizer`, at 34,809 `.availability` — UNDEFINED on an empty
// stub — and at 34,810 `.bind` on that undefined throws
// `TypeError: Cannot read properties of undefined (reading 'bind')`. That same
// TypeError is what killed the Node async oracle.
//
// MEASURED, real Chrome 155, https://www.twitch.tv/, navigator.webdriver false.
func TestChromeAIConstructorsAreFunctionsWithAvailability(t *testing.T) {
	for _, name := range []string{"Summarizer", "LanguageModel", "LanguageDetector", "Translator"} {
		api, ok := liveMeasuredAIAPIs[name]
		if !ok {
			t.Fatalf("%s is missing from the measured table; real Chrome 155 has it", name)
		}
		// MEASURED: own names are exactly these, in this order.
		want := []string{"length", "name", "prototype", "availability", "create"}
		if len(api.OwnNames) != len(want) {
			t.Fatalf("%s own names %v, want %v", name, api.OwnNames, want)
		}
		for i := range want {
			if api.OwnNames[i] != want[i] {
				t.Fatalf("%s own name %d is %q, want %q", name, i, api.OwnNames[i], want[i])
			}
		}
		if len(api.PrototypeNames) == 0 {
			t.Errorf("%s prototype carries no measured names", name)
		}
	}
}

// The availability answers are per language and are NOT uniform: answering one
// value for every language would report a browser Chrome is not.
func TestChromeAIAvailabilityIsThePerLanguageMeasurement(t *testing.T) {
	cases := []struct {
		api, language, want string
	}{
		// MEASURED, real Chrome 155.
		{"Summarizer", "en", "downloadable"},
		{"Summarizer", "it", "unavailable"},
		{"Summarizer", "xx", "unavailable"},
		{"LanguageDetector", "en", "available"},
		{"LanguageDetector", "xx", "unavailable"},
		{"Translator", "de", "downloadable"},
		{"Translator", "en", "unavailable"},
		{"Translator", "xx", "unavailable"},
	}
	for _, c := range cases {
		got := liveMeasuredAIAvailability(c.api, c.language)
		if got != c.want {
			t.Errorf("%s.availability(%q) = %q, want %q", c.api, c.language, got, c.want)
		}
	}
	// With no language at all: Summarizer and LanguageModel answer, Translator
	// THROWS, and the wording is Chrome's.
	if got := liveMeasuredAIAvailability("Summarizer", ""); got != "downloadable" {
		t.Errorf("Summarizer.availability() = %q, want \"downloadable\"", got)
	}
	if got := liveMeasuredAIAvailability("LanguageModel", ""); got != "downloadable" {
		t.Errorf("LanguageModel.availability() = %q, want \"downloadable\"", got)
	}
	want := "Failed to execute 'availability' on 'Translator': " +
		"1 argument required, but only 0 present."
	if got := liveMeasuredAIArgumentRequired["Translator"]; got != want {
		t.Errorf("Translator no-argument message %q, want %q", got, want)
	}
}

// Chrome 155 does NOT have these three, so the realm must not invent them.
func TestChromeAIAbsentConstructorsStayAbsent(t *testing.T) {
	for _, name := range []string{"Writer", "Rewriter", "Proofreader"} {
		if _, present := liveMeasuredAIAPIs[name]; present {
			t.Errorf("%s is in the measured table, but real Chrome 155 does not have it", name)
		}
	}
}
