package main

// A refetched build's clock bucket is not known precisely: the stream is
// served through a CDN, so the bucket baked into it belongs to the time the
// origin generated it, not the time we fetched it. The decoder only tries the
// centre bucket and one step either side, which is right for a page loading in
// a browser and wrong for an artifact pulled from cache.
//
// This scans a window of buckets and reports every one whose checksum accepts,
// so the real bucket is measured instead of assumed. Pure Go, no JavaScript.
import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveBucketScan walks +/- steps around the bucket for `at` and reports hits.
func liveBucketScan(input, out string, at time.Time, steps int) error {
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
	if steps <= 0 {
		steps = 64
	}
	type hit struct {
		Offset int    `json:"offset_steps"`
		At     string `json:"equivalent_utc"`
		Words  int    `json:"program_words"`
		Bucket int64  `json:"bucket"`
		Table  int    `json:"table_units"`
		Record int    `json:"string_offset"`
	}
	hits := []hit{}
	// Each step is one bucket, and a bucket spans 18000081 ms of wall clock.
	const bucketMS = 18000081
	for step := -steps; step <= steps; step++ {
		probe := at.Add(time.Duration(step) * bucketMS * time.Millisecond)
		r, decodeErr := vm.DecodeLiveProfileProgram(string(source), probe, profile)
		if decodeErr != nil || r == nil {
			continue
		}
		table := 0
		if r.Program.StringTable != nil {
			table = len(vm.UTF16Units(*r.Program.StringTable))
		}
		hits = append(hits, hit{Offset: step, At: probe.UTC().Format(time.RFC3339),
			Words: len(r.Program.Ints), Bucket: r.Bucket, Table: table, Record: r.StringOffset})
		fmt.Printf("bucket hit: step %+d (%s) bucket=%d words=%d table=%d record=%d\n",
			step, probe.UTC().Format(time.RFC3339), r.Bucket, len(r.Program.Ints), table, r.StringOffset)
	}
	if len(hits) == 0 {
		fmt.Printf("no bucket in +/-%d steps around %s decodes %s\n",
			steps, at.UTC().Format(time.RFC3339), profile.Build)
	}
	return writeJSON(filepath.Join(out, "bucket-scan.json"), map[string]any{
		"source": input, "build": profile.Build, "anchor_utc": at.UTC().Format(time.RFC3339),
		"steps": steps, "hits": hits,
		"limitation": "Checksum acceptance only. A hit means the bucket decodes a stream whose " +
			"first words match the build's checksum; it does not prove the whole program is correct.",
	})
}
