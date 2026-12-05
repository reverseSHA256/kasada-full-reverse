package vm

import (
	"strings"
	"testing"
)

// The promise research hook is used to find fields whose promise never settles,
// which is how a collector that silently never completes gets located. That
// only works if every settled promise reports settling.
//
// FulfilledPromise and RejectedPromise build an already-settled promise
// directly and used to emit only "new:", never a "settle:" event, so every
// pre-settled promise looked permanently pending. With 13 absent fonts each
// returning a rejected promise, that buried the real blockers in false ones.

func promiseObservations(t *testing.T, build func(*LiveCoreRealm) (LiveValue, error)) []string {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	seen := []string{}
	r.ObservePromise = func(event string) { seen = append(seen, event) }
	if _, err = build(r); err != nil {
		t.Fatal(err)
	}
	return seen
}

func TestFulfilledPromiseReportsItsSettlement(t *testing.T) {
	seen := promiseObservations(t, func(r *LiveCoreRealm) (LiveValue, error) {
		return r.FulfilledPromise(LivePrimitive(Number(1)))
	})
	var created, settled string
	for _, e := range seen {
		if strings.HasPrefix(e, "new:") {
			created = strings.TrimPrefix(e, "new:")
		}
		if strings.HasPrefix(e, "settle:fulfilled") {
			settled = e[strings.LastIndex(e, ":")+1:]
		}
	}
	if created == "" {
		t.Fatalf("no creation observed, got %v", seen)
	}
	if settled == "" {
		t.Fatalf("a fulfilled promise must report settling, got %v", seen)
	}
	if settled != created {
		t.Fatalf("settlement reported for %s, promise was %s", settled, created)
	}
}

func TestRejectedPromiseReportsItsSettlement(t *testing.T) {
	seen := promiseObservations(t, func(r *LiveCoreRealm) (LiveValue, error) {
		return r.RejectedPromise(LivePrimitive(String("no")))
	})
	for _, e := range seen {
		if strings.HasPrefix(e, "settle:rejected") {
			return
		}
	}
	t.Fatalf("a rejected promise must report settling, got %v", seen)
}
