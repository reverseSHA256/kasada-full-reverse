package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/dop251/goja"
)

// Run a synchronous original-code JSON probe in a fresh in-process reference
// runtime. No browser, CDP connection, network or filesystem host APIs exist.
func runGojaReference(script string) ([]byte, error) {
	runtime := goja.New()
	// Inspect the final rejection state after the synchronous run drains its
	// Promise jobs. A handler may be attached later in the same job queue.
	// Do not stringify rejection values: doing so can invoke user coercions.
	unhandled := make(map[*goja.Promise]struct{})
	runtime.SetPromiseRejectionTracker(func(promise *goja.Promise, operation goja.PromiseRejectionOperation) {
		if operation == goja.PromiseRejectionReject {
			unhandled[promise] = struct{}{}
		} else if operation == goja.PromiseRejectionHandle {
			delete(unhandled, promise)
		}
	})
	var output string
	calls := 0
	var outputErr error
	if err := runtime.Set("console", map[string]any{"log": func(call goja.FunctionCall) goja.Value {
		calls++
		value, ok := call.Argument(0).Export().(string)
		if len(call.Arguments) != 1 || !ok {
			outputErr = fmt.Errorf("original probe must log one JSON string")
		} else {
			output = value
		}
		return goja.Undefined()
	}}); err != nil {
		return nil, err
	}
	timer := time.AfterFunc(30*time.Second, func() { runtime.Interrupt("reference timeout") })
	defer timer.Stop()
	if _, err := runtime.RunString(script); err != nil {
		return nil, err
	}
	if len(unhandled) != 0 {
		return nil, fmt.Errorf("original goja probe left %d unhandled promise rejection(s)", len(unhandled))
	}
	if outputErr != nil {
		return nil, outputErr
	}
	if calls != 1 || !json.Valid([]byte(output)) {
		return nil, fmt.Errorf("original goja probe did not produce exactly one JSON report")
	}
	return append([]byte(output), '\n'), nil
}

// Run one standalone original-semantics probe script in goja and save its JSON.
func runGojaScriptFile(input, out string) error {
	script, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	report, err := runGojaReference("var __runtime=\"goja\";\n" + string(script))
	if err != nil {
		return err
	}
	return os.WriteFile(out, report, 0600)
}
