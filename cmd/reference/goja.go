package main

import (
	"fmt"

	"github.com/dop251/goja"
)

// runGoja executes a generated reference script (original VM code) in the
// pure-Go goja runtime and returns what it printed with console.log.
func runGoja(script string) (string, error) {
	rt := goja.New()
	var out string
	console := rt.NewObject()
	if err := console.Set("log", func(call goja.FunctionCall) goja.Value {
		for _, a := range call.Arguments {
			out += a.String()
		}
		out += "\n"
		return goja.Undefined()
	}); err != nil {
		return "", err
	}
	if err := rt.Set("console", console); err != nil {
		return "", err
	}
	if err := rt.Set("__runtime", "goja"); err != nil {
		return "", err
	}
	if _, err := rt.RunString(script); err != nil {
		return out, fmt.Errorf("goja: %w", err)
	}
	return out, nil
}
