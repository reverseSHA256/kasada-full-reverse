package main

// Diagnostic: does the permissions.query "query" Kind actually SETTLE for the
// names the iframe collection parks on (midi, top-level-storage-access)? The
// iframe-realm permissions chain never completes, blocking Promise B and the
// /tl post. This builds the query handler in isolation and reports each
// returned promise's state after a microtask drain. go run only; not a mode the
// production path uses.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func livePermProbe(out string) error {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		return err
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	build := domValueBuilder(r, func(string, []vm.LiveValue) {})
	queryVal, err := build(domFn{Name: "query", Len: 1, Kind: "query"}, "navigator.permissions.query")
	if err != nil {
		return err
	}

	probe := func(name string, origin bool) {
		desc, _ := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		_ = desc.Set(str("name"), str(name))
		if origin {
			_ = desc.Set(str("requestedOrigin"), str("https://sso.secureserver.net"))
		}
		list, _ := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 1)
		_ = list.Set(str("0"), vm.LiveValue{Object: desc})
		p, err := vm.LiveApply(queryVal, vm.LivePrimitive(vm.Undefined()), vm.LiveValue{Object: list}, 1<<20)
		if err != nil {
			fmt.Printf("  query(%q origin=%v): CALL ERROR %v\n", name, origin, err)
			return
		}
		if de := r.DrainMicrotasks(100000); de != nil {
			fmt.Printf("  query(%q): drain error %v\n", name, de)
		}
		if pr, ok := p.Object.(*vm.LivePromise); ok {
			result := "n/a"
			if pr.Result.Object != nil {
				if st, e := pr.Result.Object.Get(str("state")); e == nil {
					result = liveProbeStr(st)
				}
			} else {
				result = liveProbeStr(pr.Result)
			}
			fmt.Printf("  query(%q origin=%v): state=%s result.state=%s\n", name, origin, pr.State, result)
		} else {
			fmt.Printf("  query(%q): returned non-promise %T\n", name, p.Object)
		}
	}
	fmt.Println("permissions.query settlement probe (page-realm handler in isolation):")
	for _, n := range []string{"camera", "midi", "storage-access", "top-level-storage-access"} {
		probe(n, false)
	}
	probe("top-level-storage-access", true)

	// Second-realm variant: a query promise created in a SECOND realm whose job
	// host is the page realm. If it does NOT settle after draining the PAGE
	// realm, the iframe permission chain's stuck tail is explained.
	fmt.Println("permissions.query settlement probe (SECOND realm, job host = page):")
	second, err := vm.NewLiveCoreRealm()
	if err != nil {
		return err
	}
	second.SetJobHost(r)
	build2 := domValueBuilder(second, func(string, []vm.LiveValue) {})
	query2, err := build2(domFn{Name: "query", Len: 1, Kind: "query"}, "nmq.navigator.permissions.query")
	if err != nil {
		return err
	}
	for _, name := range []string{"camera", "microphone", "midi"} {
		desc, _ := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: second.ObjectPrototype}, second.Coercion)
		_ = desc.Set(str("name"), str(name))
		list, _ := vm.NewLiveArray(vm.LiveValue{Object: second.ArrayPrototype}, second.Coercion, 1)
		_ = list.Set(str("0"), vm.LiveValue{Object: desc})
		p, err := vm.LiveApply(query2, vm.LivePrimitive(vm.Undefined()), vm.LiveValue{Object: list}, 1<<20)
		if err != nil {
			fmt.Printf("  2nd query(%q): CALL ERROR %v\n", name, err)
			continue
		}
		_ = r.DrainMicrotasks(100000)
		_ = second.DrainMicrotasks(100000)
		if pr, ok := p.Object.(*vm.LivePromise); ok {
			fmt.Printf("  2nd query(%q): state=%s\n", name, pr.State)
		}
	}
	_ = out
	return nil
}

func liveProbeStr(v vm.LiveValue) string {
	if v.Object != nil {
		return "object"
	}
	switch v.Primitive.Kind {
	case vm.KindString:
		return v.Primitive.Str
	case vm.KindUndefined:
		return "undefined"
	case vm.KindNull:
		return "null"
	default:
		return fmt.Sprintf("%v", v.Primitive)
	}
}
