package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// fnvUnits mirrors the shipped checksum shape (int32 xor, binary64 product)
// over UTF-16 code units. The Frida QJS probe computes the identical function
// in JavaScript, so the two sides are comparable bit for bit.
func fnvUnits(s string) uint32 {
	state := float64(2166136261)
	for _, unit := range vm.UTF16Units(s) {
		state = float64(vm.ToInt32(state)^int32(unit)) * 16777619
	}
	return vm.ToUint32(state)
}

type live904FridaReport struct {
	Runtime           string  `json:"runtime"`
	Frida             string  `json:"frida"`
	At                int64   `json:"at"`
	DelayedKey        uint16  `json:"delayedKey"`
	Bucket            int64   `json:"bucket"`
	PreSpliceLen      int     `json:"preSpliceLen"`
	StringOffset      int     `json:"stringOffset"`
	H                 int     `json:"H"`
	G                 []int64 `json:"g"`
	RecordTag         int64   `json:"recordTag"`
	RecordLen         int     `json:"recordLen"`
	DefaultDelayedKey int64   `json:"defaultDelayedKey"`
	ProgramWords      int     `json:"programWords"`
	TableUnits        int     `json:"tableUnits"`
	Handlers          int     `json:"handlers"`
	ProgramDigest     uint32  `json:"programDigest"`
	TableDigest       uint32  `json:"tableDigest"`
	HandlerDigest     uint32  `json:"handlerDigest"`
}

// verifyLive904Frida compares the pure-Go extraction with a Frida QJS run of
// the ORIGINAL prelude. QJS is a third engine beside Node/V8 and goja, so a
// three-way agreement rules out engine-specific float or string behaviour.
//
// The build is detected from the source rather than assumed, so the same mode
// verifies 904 and 917 (and refuses a build whose constants are unknown).
func verifyLive904Frida(input, reference, out, at string, handlerKey uint16) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var fr live904FridaReport
	if err = json.Unmarshal(b, &fr); err != nil {
		return err
	}
	when := time.UnixMilli(fr.At)
	if at != "" {
		if when, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	if handlerKey == 0 {
		handlerKey = fr.DelayedKey
	}
	profile, err := vm.DetectLiveDecoderProfile(string(source))
	if err != nil {
		return err
	}
	ex, err := vm.ExtractLiveProfileScript(string(source), when, handlerKey, profile)
	if err != nil {
		return err
	}
	parts := make([]string, len(ex.Program.Ints))
	for i, w := range ex.Program.Ints {
		parts[i] = strconv.FormatInt(w, 10)
	}
	goProgram := fnvUnits(strings.Join(parts, ","))
	goTable := fnvUnits(*ex.Program.StringTable)
	goHandlers := fnvUnits(strings.Join(ex.Handlers, "\n"))
	mismatch := []string{}
	check := func(name string, got, want any) {
		if fmt.Sprint(got) != fmt.Sprint(want) {
			mismatch = append(mismatch, fmt.Sprintf("%s go=%v qjs=%v", name, got, want))
		}
	}
	check("g", fmt.Sprint(profile.Tags.String), fmt.Sprint(fr.RecordTag))
	check("bucket", ex.Bucket, fr.Bucket)
	check("pre_splice_words", ex.OriginalWords, fr.PreSpliceLen)
	check("string_offset", ex.StringOffset, fr.StringOffset)
	check("program_words", len(ex.Program.Ints), fr.ProgramWords)
	check("table_units", len(vm.UTF16Units(*ex.Program.StringTable)), fr.TableUnits)
	check("handlers", len(ex.Handlers), fr.Handlers)
	check("program_digest", goProgram, fr.ProgramDigest)
	check("table_digest", goTable, fr.TableDigest)
	check("handler_digest", goHandlers, fr.HandlerDigest)
	report := map[string]any{
		"source": input, "source_sha256": digest(source), "frida_report": reference,
		"build": profile.Build, "frida_version": fr.Frida, "frida_runtime": fr.Runtime,
		"at_ms": when.UnixMilli(), "delayed_key": handlerKey,
		"go_program_digest": goProgram, "go_table_digest": goTable, "go_handler_digest": goHandlers,
		"qjs_program_digest": fr.ProgramDigest, "qjs_table_digest": fr.TableDigest, "qjs_handler_digest": fr.HandlerDigest,
		"default_delayed_key_in_source": fr.DefaultDelayedKey,
		"mismatches":                    mismatch,
		"match":                         len(mismatch) == 0,
		"notes": "Frida 17.23.x QJS ran the ORIGINAL prelude text with only a fixed Date and a TextEncoder " +
			"declared, installed the delayed key through the original pool setter, and reported digests only.",
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "live904-frida.json"), report); err != nil {
		return err
	}
	if len(mismatch) != 0 {
		return fmt.Errorf("pure-Go 904 extraction differs from Frida QJS: %s", strings.Join(mismatch, "; "))
	}
	return nil
}
