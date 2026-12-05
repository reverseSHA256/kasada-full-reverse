package main

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestRecordedXHRCompletionDeliversSavedResponse(t *testing.T) {
	for _, body := range []string{"", "example text"} {
		t.Run(body, func(t *testing.T) {
			liveCapturedXHRs = nil
			t.Cleanup(func() { liveCapturedXHRs = nil })
			r, err := vm.NewLiveCoreRealm()
			if err != nil {
				t.Fatal(err)
			}
			if err = installBootstrapXHRFixture(r, func(string, []vm.LiveValue) {}); err != nil {
				t.Fatal(err)
			}
			str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
			ctor, _ := r.Global.Get(str("XMLHttpRequest"))
			target, err := ctor.Object.(interface {
				Construct([]vm.LiveValue) (vm.LiveValue, error)
			}).Construct(nil)
			if err != nil {
				t.Fatal(err)
			}
			call := func(name string, args ...vm.LiveValue) vm.LiveValue {
				fn, e := target.Object.Get(str(name))
				if e != nil {
					t.Fatal(e)
				}
				v, e := fn.Object.(vm.LiveCallable).Call(target, args)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			observed := []string{}
			callback, err := r.NativeFunction("callback", 1, false, func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				if this.Object != target.Object {
					t.Fatal("lost callback receiver")
				}
				event := args[0].Object
				eventTarget, _ := event.Get(str("target"))
				if eventTarget.Object != target.Object {
					t.Fatal("lost event target")
				}
				kind, _ := event.Get(str("type"))
				state, _ := target.Object.Get(str("readyState"))
				observed = append(observed, string(kind.Primitive.Str)+":"+vm.FormatNumber(state.Primitive.Num))
				status, _ := target.Object.Get(str("status"))
				if status.Primitive.Num != 200 {
					t.Fatal("response status unavailable")
				}
				if got := call("getResponseHeader", str("x-example")); got.Primitive.Str != "saved" {
					t.Fatal("saved response header unavailable")
				}
				if call("getResponseHeader", str("set-cookie")).Primitive.Kind != vm.KindNull {
					t.Fatal("Set-Cookie must remain hidden")
				}
				return vm.LivePrimitive(vm.Undefined()), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"onreadystatechange", "onload", "onloadend"} {
				if err = target.Object.Set(str(name), vm.LiveValue{Object: callback}); err != nil {
					t.Fatal(err)
				}
			}
			call("open", str("POST"), str("/tl"))
			call("send", str("request"))
			if len(observed) != 0 {
				t.Fatal("send must not invent a response")
			}
			if call("getResponseHeader", str("x-example")).Primitive.Kind != vm.KindNull {
				t.Fatal("response exposed before completion")
			}
			request := liveCapturedXHRs[0]
			if err = request.Complete(200, http.Header{"X-Example": []string{"saved"}, "Set-Cookie": []string{"private"}}, []byte(body)); err != nil {
				t.Fatal(err)
			}
			expected := []string{"readystatechange:2"}
			if body != "" {
				expected = append(expected, "readystatechange:3")
			}
			expected = append(expected, "readystatechange:4", "load:4", "loadend:4")
			if !reflect.DeepEqual(observed, expected) {
				t.Fatalf("events=%v want %v", observed, expected)
			}
			got, _ := target.Object.Get(str("responseText"))
			if got.Primitive.Str != body {
				t.Fatal("response body changed")
			}
			if liveXHRResponseSurface(request)["completion_delivered"] != true || request.AtSend["completion_delivered"] != false {
				t.Fatal("completion diagnostic changed send snapshot")
			}
			if err = request.Complete(200, nil, nil); err == nil {
				t.Fatal("duplicate completion accepted")
			}
		})
	}
}

func TestSavedXHRResponseMatchesResolvedSameEndpoint(t *testing.T) {
	saved := "https://example.test/base/tl"
	for _, test := range []struct {
		request string
		want    bool
	}{{"/base/tl", true}, {"tl", true}, {saved, true}, {"https://other.test/base/tl", false}, {"/base/tl?different=1", false}} {
		if got := liveSavedXHRMatches(saved, test.request, "https://example.test/base/fp?v=1"); got != test.want {
			t.Fatalf("request %q matched=%t", test.request, got)
		}
	}
}
