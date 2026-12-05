package main

import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// This is an inspection of retained recorder objects, not a simulated network
// completion. In particular, zero listeners does not establish behavior on a
// different source, or behavior after callbacks which this recorder never fires.
func liveXHRResponseSurface(request liveCapturedXHR) map[string]any {
	result := map[string]any{"completion_delivered": false}
	if request.Completed != nil {
		result["completion_delivered"] = *request.Completed
	}
	for _, name := range []string{"onreadystatechange", "onload", "onloadend", "onerror", "onabort", "ontimeout", "readyState", "status"} {
		if request.Object == nil {
			result[name] = "missing-object"
			continue
		}
		value, err := request.Object.Get(vm.LivePrimitive(vm.String(name)))
		if err != nil {
			result[name] = "read-error: " + err.Error()
			continue
		}
		if _, callable := value.Object.(vm.LiveCallable); callable {
			result[name] = "callable"
		} else if value.Object != nil {
			result[name] = "object"
		} else if value.Primitive.Kind == vm.KindNumber {
			result[name] = value.Primitive.Num
		} else {
			result[name] = value.Primitive.Source()
		}
	}
	listeners := map[string]int{}
	for name, values := range request.Listeners {
		listeners[name] = len(values)
	}
	result["registered_listeners"] = listeners
	return result
}

func liveXHRResponseTrace(steps []*vm.LiveKernelStep, describe func(vm.LiveValue) any, detail func(vm.LiveValue) string) []map[string]any {
	result := []map[string]any{}
	if len(steps) > 10000 {
		steps = steps[:10000]
	}
	for _, step := range steps {
		reads := []map[string]any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{"pc": describe(read.PC), "kind": read.Kind, "value": describe(read.Value), "detail": detail(read.Value)})
		}
		result = append(result, map[string]any{"pc": describe(step.PC), "source": step.Source, "reads": reads})
	}
	return result
}

func liveXHRResponseReadSummary(steps []*vm.LiveKernelStep) map[string][]int {
	result := map[string][]int{}
	for _, key := range []string{"readyState", "status", "responseText", "reload", "parse", "getResponseHeader", "x-kpsdk-ct", "x-kpsdk-cr", "x-kpsdk-st", "x-kpsdk-r"} {
		result[key] = []int{}
	}
	for _, step := range steps {
		for _, read := range step.Reads {
			if read.Value.Object != nil || read.Value.Symbol != nil || read.Value.Primitive.Kind != vm.KindString {
				continue
			}
			key := read.Value.Primitive.Str
			if _, found := result[key]; found {
				result[key] = append(result[key], int(read.PC.Primitive.Num))
			}
		}
	}
	return result
}

// Delivers a saved completed textual HTTP response. This intentionally supports
// only the response shape used in this investigation, not the full XHR spec.
// It is never invoked by send or by the live header-emission path.
func liveCompleteRecordedXHR(r *vm.LiveCoreRealm, request *liveCapturedXHR, status int, body []byte, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	if status < 200 || status > 599 {
		return fmt.Errorf("saved XHR completion requires a completed HTTP response")
	}
	target := vm.LiveValue{Object: request.Object}
	dispatch := func(name string) error {
		event, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		for _, field := range []struct {
			name  string
			value vm.LiveValue
		}{{"type", str(name)}, {"target", target}, {"currentTarget", target}} {
			if err = event.Set(str(field.name), field.value); err != nil {
				return err
			}
		}
		record("xhr.dispatch", []vm.LiveValue{str(name)})
		callback, err := request.Object.Get(str("on" + name))
		if err != nil {
			return err
		}
		listeners := append([]vm.LiveValue{}, request.Listeners[name]...)
		if call, ok := callback.Object.(vm.LiveCallable); ok {
			if _, err = call.Call(target, []vm.LiveValue{{Object: event}}); err != nil {
				return err
			}
		}
		for _, listener := range listeners {
			if call, ok := listener.Object.(vm.LiveCallable); ok {
				if _, err = call.Call(target, []vm.LiveValue{{Object: event}}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	set := func(name string, value vm.LiveValue) error { return request.Object.Set(str(name), value) }
	if err := set("status", vm.LivePrimitive(vm.Number(float64(status)))); err != nil {
		return err
	}
	if err := set("readyState", vm.LivePrimitive(vm.Number(2))); err != nil {
		return err
	}
	if err := dispatch("readystatechange"); err != nil {
		return err
	}
	if err := set("responseText", str(string(body))); err != nil {
		return err
	}
	if err := set("response", str(string(body))); err != nil {
		return err
	}
	if len(body) > 0 {
		if err := set("readyState", vm.LivePrimitive(vm.Number(3))); err != nil {
			return err
		}
		if err := dispatch("readystatechange"); err != nil {
			return err
		}
	}
	if err := set("readyState", vm.LivePrimitive(vm.Number(4))); err != nil {
		return err
	}
	if err := dispatch("readystatechange"); err != nil {
		return err
	}
	if err := dispatch("load"); err != nil {
		return err
	}
	return dispatch("loadend")
}
