package main

import (
	"os"
	"strings"
)

// liveBisect skips a named fixture step when LIVE_DISABLE lists it
// (comma-separated). Research switch for isolating fixture regressions.
func liveBisect(name string, step func() error) error {
	for _, off := range strings.Split(os.Getenv("LIVE_DISABLE"), ",") {
		if strings.TrimSpace(off) == name {
			return nil
		}
	}
	return step()
}
