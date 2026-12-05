package main

// Each build installs its handler-pool "delayed key" at run time, so it is not
// a literal in the source. The only test the original offers is that every
// delayed handler body must decode to printable ASCII and parse; for 904 that
// left exactly one of 65,536 candidates.
//
// This runs that search in pure Go against whichever build the source is, and
// reports every surviving candidate rather than the first, so an ambiguous
// result is visible instead of being presented as the answer.
import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveDelayedKeySearch(input, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	profile, err := vm.DetectLiveDecoderProfile(string(source))
	if err != nil {
		return err
	}
	keys, err := vm.BruteForceLiveDelayedKey(string(source), profile)
	if err != nil {
		return err
	}
	fmt.Printf("%s delayed key candidates: %v\n", profile.Build, keys)
	report := map[string]any{
		"source": input, "source_sha256": digest(source), "build": profile.Build,
		"candidates": keys, "candidate_count": len(keys), "search_space": 1 << 16,
		"test": "every delayed handler body must decode to printable ASCII and parse",
		"limitation": "A single candidate is the key only if the pool shape is this build's. " +
			"Several candidates mean the parse test is not discriminating here and the key must " +
			"be confirmed against the ORIGINAL pool Proxy.",
	}
	if len(keys) == 1 {
		// With the key known the whole artifact decodes, so record the shape the
		// rest of the port depends on.
		if ex, exErr := vm.ExtractLiveProfileScript(string(source), time.Now(), keys[0], profile); exErr == nil {
			table := 0
			if ex.Program.StringTable != nil {
				table = len(vm.UTF16Units(*ex.Program.StringTable))
			}
			report["extraction"] = map[string]any{
				"program_words": len(ex.Program.Ints), "table_units": table,
				"handlers": len(ex.Handlers), "string_offset": ex.StringOffset,
				"bucket": ex.Bucket, "pre_splice_words": ex.OriginalWords,
			}
			fmt.Printf("%s extracts: %d program words, %d table units, %d handlers\n",
				profile.Build, len(ex.Program.Ints), table, len(ex.Handlers))
		} else {
			report["extraction_error"] = exErr.Error()
			fmt.Printf("%s key %d found but extraction failed: %v\n", profile.Build, keys[0], exErr)
		}
	}
	return writeJSON(filepath.Join(out, "delayed-key.json"), report)
}
