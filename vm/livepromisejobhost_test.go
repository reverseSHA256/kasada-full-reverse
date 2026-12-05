package vm

import "testing"

// A same-origin iframe shares ONE event loop (one microtask queue) with its
// page: a V8 isolate has a single job queue across all its realms/contexts. Our
// second realm had its own PromiseJobs that the run never drained, so a promise
// created in the second realm (e.g. navigator.permissions.query in the iframe
// contentWindow) never ran its reactions, its aggregating Promise.allSettled
// never fulfilled, and the collector promise B never settled -> /tl never
// posted (remaining.md: the permissions chain's midi/top-level-storage-access
// promises were among the 5 never-settled).
//
// SetJobHost makes a realm enqueue its promise jobs onto the host realm's
// queue, so draining the page realm drains both realms' jobs in one checkpoint.
func TestSecondRealmJobsRunOnHostQueue(t *testing.T) {
	page, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	second.SetJobHost(page)

	// A promise created and fulfilled in the SECOND realm.
	p, err := second.FulfilledPromise(LivePrimitive(String("ok")))
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	handler, err := second.NativeFunction("onFulfilled", 1, false,
		func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			ran = true
			if len(args) != 1 || args[0].Primitive.Str != "ok" {
				t.Errorf("handler got %v, want \"ok\"", args)
			}
			return LivePrimitive(Undefined()), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	// Attaching .then on the second-realm promise enqueues a reaction job.
	if _, err = second.promiseThen(p, []LiveValue{{Object: handler}}); err != nil {
		t.Fatal(err)
	}

	// The job must land on the PAGE realm's queue, not the second realm's.
	if got := len(second.PromiseJobs); got != 0 {
		t.Errorf("second realm kept %d jobs; with a job host it must enqueue on the host", got)
	}
	if got := len(page.PromiseJobs); got != 1 {
		t.Fatalf("page realm has %d jobs, want 1 routed from the second realm", got)
	}

	// Draining the PAGE realm runs the second realm's reaction.
	if err = page.DrainMicrotasks(100); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Error("second-realm promise reaction never ran when the host queue was drained")
	}
}

// Without a job host, the old behaviour holds: the realm keeps its own jobs.
func TestRealmWithoutJobHostKeepsOwnJobs(t *testing.T) {
	page, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	p, err := second.FulfilledPromise(LivePrimitive(String("ok")))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := second.NativeFunction("onFulfilled", 1, false,
		func(LiveValue, []LiveValue) (LiveValue, error) { return LivePrimitive(Undefined()), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = second.promiseThen(p, []LiveValue{{Object: handler}}); err != nil {
		t.Fatal(err)
	}
	if got := len(second.PromiseJobs); got != 1 {
		t.Errorf("without a job host the realm must keep its own job, got %d", got)
	}
	if got := len(page.PromiseJobs); got != 0 {
		t.Errorf("page realm must not receive jobs without being a host, got %d", got)
	}
}
