package main

import (
	"strings"
	"testing"
)

func TestGojaReferencePromiseJobs(t *testing.T) {
	result, err := runGojaReference(`
var events = ["sync"];
Promise.resolve().then(function () {
  events.push("first");
  Promise.resolve().then(function () { events.push("nested"); });
}).then(function () {
  events.push("after");
  console.log(JSON.stringify(events));
});
Promise.resolve().then(function () { events.push("peer"); });
`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(result), "[\"sync\",\"first\",\"peer\",\"nested\",\"after\"]\n"; got != want {
		t.Fatalf("promise job order: got %q, want %q", got, want)
	}
}

func TestGojaReferenceRejectsUnhandledPromises(t *testing.T) {
	for name, script := range map[string]string{
		"direct":   `console.log("{}"); Promise.reject("failure");`,
		"callback": `console.log("{}"); Promise.resolve().then(function () { throw new Error("failure"); });`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := runGojaReference(script); err == nil || !strings.Contains(err.Error(), "unhandled promise rejection") {
				t.Fatalf("expected unhandled rejection error, got %v", err)
			}
		})
	}
}

func TestGojaReferenceAllowsHandledRejection(t *testing.T) {
	result, err := runGojaReference(`
var rejected = Promise.reject("failure");
Promise.resolve().then(function () {
  rejected.catch(function () { console.log("{\"handled\":true}"); });
});
`)
	if err != nil {
		t.Fatal(err)
	}
	if string(result) != "{\"handled\":true}\n" {
		t.Fatalf("unexpected report %q", result)
	}
}

func TestGojaReferenceValidatesReports(t *testing.T) {
	for name, script := range map[string]string{
		"missing":      `1 + 1;`,
		"duplicate":    `console.log("{}"); console.log("{}");`,
		"invalid-json": `console.log("invalid");`,
		"non-string":   `console.log({});`,
		"arguments":    `console.log("{}", "extra");`,
		"exception":    `console.log("{}"); throw new Error("failure");`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := runGojaReference(script); err == nil {
				t.Fatal("accepted an invalid reference run")
			}
		})
	}
}

func TestGojaReferenceUsesFreshRuntimeWithoutHostBindings(t *testing.T) {
	if _, err := runGojaReference(`var retained = 42; console.log("{}");`); err != nil {
		t.Fatal(err)
	}
	result, err := runGojaReference(`console.log(JSON.stringify([typeof retained, typeof require, typeof process, typeof fetch, typeof window, typeof setTimeout]));`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(result), "[\"undefined\",\"undefined\",\"undefined\",\"undefined\",\"undefined\",\"undefined\"]\n"; got != want {
		t.Fatalf("unexpected runtime bindings: %q", got)
	}
}
