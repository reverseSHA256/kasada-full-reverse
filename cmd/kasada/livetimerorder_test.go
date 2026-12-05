package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// A task runs only once the microtask queue is empty. Both hosts drained
// microtasks only AFTER each timer callback and never before the first one, so
// on entry to the timer loop — the moment the synchronous phase ends with
// promise jobs still queued — the first timer fired ahead of them.
//
// That is why the fingerprint collectors lost their races: each is
// Promise.race([collect(), new Promise(r => setTimeout(() => r("timeout"), 800))]),
// and a collector that resolves through microtasks at virtual time 0 should
// always beat an 800 ms timer. Because both hosts had the identical fault, the
// differential stayed green while both were wrong about a real browser.

func TestTimerQueueDrainsMicrotasksBeforeFiringATimer(t *testing.T) {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	order := []string{}
	note := func(label string) (vm.LiveObject, error) {
		return r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			order = append(order, label)
			return vm.LivePrimitive(vm.Undefined()), nil
		})
	}
	// A microtask queued before the loop starts, exactly as the end of the
	// synchronous phase leaves one.
	resolved, err := r.FulfilledPromise(vm.LivePrimitive(vm.Number(1)))
	if err != nil {
		t.Fatal(err)
	}
	onFulfilled, err := note("microtask")
	if err != nil {
		t.Fatal(err)
	}
	then, err := resolved.Object.Get(vm.LivePrimitive(vm.String("then")))
	if err != nil {
		t.Fatal(err)
	}
	callable, ok := then.Object.(vm.LiveCallable)
	if !ok {
		t.Fatal("promise.then is not callable")
	}
	if _, err = callable.Call(resolved, []vm.LiveValue{{Object: onFulfilled}}); err != nil {
		t.Fatal(err)
	}
	timerFn, err := note("timer")
	if err != nil {
		t.Fatal(err)
	}
	queue := &bootstrapTimerQueue{}
	queue.entries = append(queue.entries, &bootstrapTimerEntry{
		id: 1, fn: vm.LiveValue{Object: timerFn}, delay: 800, at: 800})
	if _, err = queue.Run(r, 4, func(string, []vm.LiveValue) {}, func(error) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 {
		t.Fatalf("expected both callbacks to run, got %v", order)
	}
	if order[0] != "microtask" {
		t.Fatalf("ran %v; a pending microtask must run before the first timer, "+
			"or an 800ms timeout beats a collector that resolved at virtual time 0", order)
	}
}
