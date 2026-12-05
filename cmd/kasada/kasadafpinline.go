package main

import (
	"fmt"
	"os"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// kasadaFPInline writes the inline ips.js carried by a captured /fp document,
// so a document saved from a real browser (e.g. a NetLog capture) can be fed
// to kasada-vm-replay, which expects ips.js beside fp.body.
func kasadaFPInline(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	fp, err := vm.ParseFPDocument(string(raw))
	if err != nil {
		return err
	}
	if fp.InlineSource == "" {
		return fmt.Errorf("fp document has no inline ips source")
	}
	return os.WriteFile(out, []byte(fp.InlineSource), 0600)
}
