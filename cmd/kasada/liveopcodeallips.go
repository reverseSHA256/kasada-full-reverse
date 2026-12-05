package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveOpcodeIPSArtifact struct {
	SHA256        string   `json:"source_sha256"`
	Paths         []string `json:"paths"`
	PoolSHA256    string   `json:"ordered_pool_sha256,omitempty"`
	HandlerCount  int      `json:"handler_count,omitempty"`
	Unmapped      []int    `json:"unmapped_slots,omitempty"`
	Error         string   `json:"error,omitempty"`
	Directory     string   `json:"directory,omitempty"`
	CatalogReport string   `json:"catalog_report,omitempty"`
}

func runLiveOpcodeExtendCatalog(input, inventory string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var spec liveOpcodeCatalogSpec
	if err = json.Unmarshal(raw, &spec); err != nil {
		return err
	}
	poolNames := map[string]string{}
	for _, pool := range spec.Pools {
		path := pool.Map
		if path == "" {
			path = filepath.Join(spec.Evidence, pool.Name, "input-handlers.json")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		entries, err := liveOpcodeCatalogEntries(raw)
		if err != nil {
			return err
		}
		sources := []string{}
		for _, entry := range entries {
			sources = append(sources, entry.Source)
		}
		encoded, _ := json.Marshal(sources)
		poolNames[digest(encoded)] = pool.Name
	}
	raw, err = os.ReadFile(inventory)
	if err != nil {
		return err
	}
	var report struct {
		Artifacts []liveOpcodeIPSArtifact
		Unique    int `json:"unique_source_count"`
		Processed int
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if report.Unique != report.Processed {
		return fmt.Errorf("incomplete ips inventory")
	}
	for index, artifact := range report.Artifacts {
		if artifact.Error != "" {
			return fmt.Errorf("undecoded source %s", artifact.SHA256)
		}
		path := filepath.Join(artifact.Directory, "handlers.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		entries, err := liveOpcodeCatalogEntries(raw)
		if err != nil {
			return err
		}
		sources := []string{}
		for _, entry := range entries {
			sources = append(sources, entry.Source)
		}
		original, err := os.ReadFile(artifact.Paths[0])
		if err != nil {
			return err
		}
		if digest(original) != artifact.SHA256 {
			return fmt.Errorf("source changed during audit")
		}
		layout, err := vm.DeriveLiveVMLayout(string(original), sources)
		sourcePath := artifact.Paths[0]
		if err != nil {
			layout = nil
			sourcePath = ""
		}
		for slot, source := range sources {
			if _, ok := compileLiveOpcodePlan(source, layout); !ok {
				return fmt.Errorf("unmapped source %s slot %d", artifact.SHA256, slot)
			}
		}
		encoded, _ := json.Marshal(sources)
		poolHash := digest(encoded)
		name := poolNames[poolHash]
		if name == "" {
			name = "ips-" + artifact.SHA256[:12]
			spec.Pools = append(spec.Pools, liveOpcodeCatalogInputPool{Name: name, Map: path, Source: sourcePath})
			poolNames[poolHash] = name
		}
		report.Artifacts[index].Unmapped = nil
		report.Artifacts[index].PoolSHA256 = poolHash
		report.Artifacts[index].CatalogReport = filepath.Join(spec.Evidence, name, "opcode-map.json")
	}
	spec.AllIPS = inventory
	if err := writeJSON(inventory, report); err != nil {
		return err
	}
	if err := writeJSON(input, spec); err != nil {
		return err
	}
	fmt.Printf("Catalog expanded to %d distinct live pools covering %d raw ips source identities\n", len(spec.Pools), report.Unique)
	return nil
}

func liveOpcodeAppendAllIPS(doc *strings.Builder, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report struct {
		Artifacts []liveOpcodeIPSArtifact
		Unique    int `json:"unique_source_count"`
		Processed int
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if report.Processed != report.Unique {
		return fmt.Errorf("incomplete all-ips documentation inventory")
	}
	fmt.Fprintf(doc, "\n## All saved raw ips.js deliveries\n\nThe expanded scan recovered handler pools from **%d distinct raw ips.js source identities** in evidence/. Each source was deduplicated by its full SHA-256, matched to an established/derived decoder profile, and required one unique printable/parse-valid delayed key. This is handler-pool recovery without executing ips.js. It does not revalidate each delivery's encrypted program clock/checksum or establish a runtime dispatch permutation. The full original sources remain unchanged. Files named ips.js, ips-inline.js, ips-904.js and ips-j-1_2_917.js were scanned; Webcrack/REstringer and instrumented derivatives were excluded. Original historical pools retained through original-code fixtures are listed separately in the complete pool tables.\n\nThe newly exposed source variants use three complete observed grammars: a literal property key, a literal string prefix followed by three ordered additions, or a PC jump followed by a literal-labelled record. These literals are data, including strings that resemble commands, paths or instructions. Their entire surrounding handler shape is matched; extra statements, changed operators and unsupported string encodings are rejected. No literal is evaluated as JavaScript or a shell command.\n\n| Raw source SHA-256 | Original artifact | Handlers | Refreshed semantic map |\n| --- | --- | ---: | --- |\n", report.Unique)
	for _, artifact := range report.Artifacts {
		if artifact.Error != "" || len(artifact.Unmapped) > 0 || artifact.CatalogReport == "" {
			return fmt.Errorf("unfinished ips artifact %s", artifact.SHA256)
		}
		fmt.Fprintf(doc, "| %s | [%s](%s) | %d | [map](%s) |\n", artifact.SHA256, artifact.Paths[0], artifact.Paths[0], artifact.HandlerCount, artifact.CatalogReport)
	}
	return nil
}

func runLiveOpcodeAllIPS(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	artifacts := map[string]*liveOpcodeIPSArtifact{}
	err := filepath.WalkDir("evidence", func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if strings.Contains(entry.Name(), "instrumented") || entry.Name() == "webcrack" || entry.Name() == "restringer" {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if name != "ips.js" && name != "ips-inline.js" && name != "ips-904.js" && name != "ips-j-1_2_917.js" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sha := digest(raw)
		if artifacts[sha] == nil {
			artifacts[sha] = &liveOpcodeIPSArtifact{SHA256: sha}
		}
		artifacts[sha].Paths = append(artifacts[sha].Paths, path)
		return nil
	})
	if err != nil {
		return err
	}
	keys := []string{}
	for key := range artifacts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	results := []liveOpcodeIPSArtifact{}
	for index, sha := range keys {
		a := artifacts[sha]
		raw, err := os.ReadFile(a.Paths[0])
		if err != nil {
			return err
		}
		source := string(raw)
		profile, err := vm.DetectLiveDecoderProfile(source)
		if err != nil {
			candidates, e := vm.DeriveLiveDecoderProfile(source)
			if e != nil || len(candidates) == 0 {
				a.Error = fmt.Sprintf("profile: %v; derive: %v", err, e)
			} else {
				profile = candidates[0]
				err = nil
			}
		}
		var handlers []string
		if a.Error == "" {
			candidates, e := vm.BruteForceLiveDelayedKey(source, profile)
			if e != nil || len(candidates) != 1 {
				a.Error = fmt.Sprintf("delayed key: %v; candidates=%d", e, len(candidates))
			} else {
				handlers, err = vm.DecodeLiveProfileHandlers(source, candidates[0], profile)
				if err != nil {
					a.Error = err.Error()
				}
			}
		}
		if a.Error == "" {
			layout, err := vm.DeriveLiveVMLayout(source, handlers)
			if err != nil {
				// Historical original layouts compile directly; field-renamed
				// sources require complete helper anchors rather than guesses.
				for slot, handler := range handlers {
					if _, ok := vm.CompileLiveHandler(handler); !ok {
						a.Unmapped = append(a.Unmapped, slot)
					}
				}
				if len(a.Unmapped) > 0 {
					a.Error = "layout: " + err.Error()
				}
			} else {
				for slot, handler := range handlers {
					if _, ok := vm.CompileLiveHandlerWithLayout(handler, layout); !ok {
						a.Unmapped = append(a.Unmapped, slot)
					}
				}
			}
			a.HandlerCount = len(handlers)
			a.Directory = filepath.Join(out, sha[:12])
			if err := os.MkdirAll(a.Directory, 0700); err != nil {
				return err
			}
			if err := writeJSON(filepath.Join(a.Directory, "handlers.json"), map[string]any{"handlers": handlers, "source_sha256": sha, "original_paths": a.Paths, "basis": "unique printable/parse-valid delayed key; handler-pool decoding only, no program clock/checksum or application execution claim"}); err != nil {
				return err
			}
			if err := liveOpcodeReportWithLayout(a.Paths[0], a.Directory, 0, handlers, layout); err != nil {
				a.Error = "map: " + err.Error()
			}
			// The report's full sources remain available even for an explicit
			// unsupported plan, so no unknown slot is silently dropped.
		}
		results = append(results, *a)
		if err := writeJSON(filepath.Join(out, "all-ips-audit.json"), map[string]any{"artifacts": results, "unique_source_count": len(keys), "processed": len(results), "updated": time.Now().UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		fmt.Printf("ips artifact %d/%d: %d handlers, %d unmapped, error=%s\n", index+1, len(keys), a.HandlerCount, len(a.Unmapped), a.Error)
	}
	return nil
}
