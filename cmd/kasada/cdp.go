package main

import "fmt"

// CDP is banned (user, 2026-10-22). The client that lived here was deleted as
// dead code on 2026-11-15; this stub only rejects the historical command.
func captureOwnedCDP(url, out string) error {
	return fmt.Errorf("CDP is disabled by the user's standing instruction; use native Chrome, goja or Babel AST")
}
