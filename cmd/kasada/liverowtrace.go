package main

// LIVE904_ROWTRACE=<n>: attribute each element of the /tl row array (the
// stringified array with exactly n elements, 461 on j-1.2.936) to the VM step
// that last wrote it. Feed a step to LIVE904_WINDOW to read the collector.

import (
	"os"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveCurrentStep int

type liveRowWrite struct {
	Step  int    `json:"step"`
	Value string `json:"value"`
	inner *vm.LiveArray
	// Collector is the write of the row array's element 0 (the collector's
	// own result), when the row is an array.
	Collector *liveRowWrite `json:"collector,omitempty"`
}

var (
	liveRowWrites  map[*vm.LiveArray]map[uint64]liveRowWrite
	liveRowArray   *vm.LiveArray
	liveRowTraceOn bool
)

func liveRowTraceInstall() {
	n, err := strconv.Atoi(os.Getenv("LIVE904_ROWTRACE"))
	if err != nil || n <= 0 {
		vm.LiveArrayIndexWriteHook, vm.LiveJSONStringifyHook = nil, nil
		return
	}
	liveRowTraceOn = true
	liveRowWrites = map[*vm.LiveArray]map[uint64]liveRowWrite{}
	liveRowArray = nil
	vm.LiveArrayIndexWriteHook = func(a *vm.LiveArray, index uint64, value vm.LiveValue) {
		m := liveRowWrites[a]
		if m == nil {
			m = map[uint64]liveRowWrite{}
			liveRowWrites[a] = m
		}
		text := ""
		if value.Object == nil && value.Symbol == nil {
			text = value.Primitive.Source()
			if len(text) > 60 {
				text = text[:60]
			}
		} else if value.Object != nil {
			text = "object"
		}
		w := liveRowWrite{Step: liveCurrentStep, Value: text}
		if inner, ok := value.Object.(*vm.LiveArray); ok {
			w.inner = inner
		}
		m[index] = w
	}
	vm.LiveJSONStringifyHook = func(v vm.LiveValue) {
		if a, ok := v.Object.(*vm.LiveArray); ok && liveRowArray == nil {
			if length, err := a.Get(vm.LivePrimitive(vm.String("length"))); err == nil && int(length.Primitive.Num) == n {
				liveRowArray = a
			}
		}
	}
}

// liveRowTraceReport returns index -> last write for the captured array.
func liveRowTraceReport() map[string]liveRowWrite {
	if !liveRowTraceOn || liveRowArray == nil {
		return nil
	}
	out := map[string]liveRowWrite{}
	for index, w := range liveRowWrites[liveRowArray] {
		if w.inner != nil {
			if first, ok := liveRowWrites[w.inner][0]; ok {
				c := first
				c.inner = nil
				w.Collector = &c
			}
		}
		w.inner = nil
		out[strconv.FormatUint(index, 10)] = w
	}
	return out
}
