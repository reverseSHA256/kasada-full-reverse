package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveOpcodeAuditPool struct {
	SHA256    string   `json:"ordered_pool_sha256"`
	Count     int      `json:"handler_count"`
	Paths     []string `json:"paths"`
	Uncovered []string `json:"source_hashes_outside_catalog"`
}
type liveOpcodeWorkspaceAudit struct {
	JSONFiles      int                   `json:"json_files_scanned"`
	CandidateFiles int                   `json:"candidate_files"`
	CatalogSources int                   `json:"unique_catalog_sources"`
	Pools          []liveOpcodeAuditPool `json:"pools"`
	Unknown        map[string]string     `json:"sources_outside_catalog"`
	Errors         map[string]string     `json:"unreadable_candidates"`
}

func liveOpcodeAuditCandidates(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buffer := make([]byte, 64*1024+32)
	tail := 0
	for {
		n, err := f.Read(buffer[tail:])
		data := buffer[:tail+n]
		if bytes.Contains(data, []byte(`"handlers"`)) || bytes.Contains(data, []byte(`"Handlers"`)) || bytes.Contains(data, []byte(`"entries"`)) || bytes.Contains(data, []byte(`"Entries"`)) {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		tail = len(data)
		if tail > 32 {
			tail = 32
		}
		copy(buffer, data[len(data)-tail:])
	}
}

func liveOpcodeAuditSources(raw []byte) ([]string, error) {
	var direct []string
	if json.Unmarshal(raw, &direct) == nil && len(direct) > 0 {
		for _, source := range direct {
			if !strings.HasPrefix(source, "function(") && !strings.HasPrefix(source, "function (") {
				return nil, nil
			}
		}
		return direct, nil
	}
	entries, err := liveOpcodeCatalogEntries(raw)
	if err != nil {
		return nil, nil
	} // valid JSON reports that are not source-pool schemas
	if len(entries) == 0 {
		return nil, nil
	}
	sources := make([]string, len(entries))
	for index, entry := range entries {
		if entry.Source == "" || (!strings.HasPrefix(entry.Source, "function(") && !strings.HasPrefix(entry.Source, "function (")) {
			return nil, nil
		}
		// Partial original-fixture catalogs retain their order for provenance;
		// only exact sources, never a presumed contiguous opcode map, are used.
		sources[index] = entry.Source
	}
	return sources, nil
}

func runLiveOpcodeWorkspaceAudit(catalogDir, out string) error {
	audit := liveOpcodeWorkspaceAudit{Unknown: map[string]string{}, Errors: map[string]string{}}
	known := map[string]bool{}
	maps, err := filepath.Glob(filepath.Join(catalogDir, "*", "opcode-map.json"))
	if err != nil {
		return err
	}
	for _, path := range append(maps, "source/handlers.json") {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sources, _ := liveOpcodeAuditSources(raw)
		for _, source := range sources {
			known[digest([]byte(source))] = true
		}
	}
	audit.CatalogSources = len(known)
	pools := map[string]*liveOpcodeAuditPool{}
	for _, root := range []string{"source", "evidence", "vm/testdata"} {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				audit.Errors[path] = walkErr.Error()
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if filepath.Ext(path) != ".json" {
				return nil
			}
			audit.JSONFiles++
			candidate, err := liveOpcodeAuditCandidates(path)
			if err != nil {
				audit.Errors[path] = err.Error()
				return nil
			}
			if path == "source/handlers.json" || strings.Contains(filepath.Base(path), "handlers") {
				candidate = true
			}
			if !candidate {
				return nil
			}
			audit.CandidateFiles++
			raw, err := os.ReadFile(path)
			if err != nil {
				audit.Errors[path] = err.Error()
				return nil
			}
			if !json.Valid(raw) {
				audit.Errors[path] = "invalid JSON"
				return nil
			}
			sources, err := liveOpcodeAuditSources(raw)
			if err != nil {
				audit.Errors[path] = err.Error()
				return nil
			}
			if len(sources) == 0 {
				return nil
			}
			encoded, _ := json.Marshal(sources)
			hash := digest(encoded)
			pool := pools[hash]
			if pool == nil {
				pool = &liveOpcodeAuditPool{SHA256: hash, Count: len(sources)}
				pools[hash] = pool
				for _, source := range sources {
					sha := digest([]byte(source))
					if !known[sha] {
						pool.Uncovered = append(pool.Uncovered, sha)
						audit.Unknown[sha] = source
					}
				}
			}
			pool.Paths = append(pool.Paths, path)
			return nil
		})
		if err != nil {
			return err
		}
	}
	// p.js wrapper sources are input data too, even when no handler dump exists.
	for _, path := range []string{"source/p.js", "evidence/2026-10-19/src904/p-904.js"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sources, err := liveOpcodeWrapperHandlers(string(raw))
		if err != nil {
			audit.Errors[path] = err.Error()
			continue
		}
		encoded, _ := json.Marshal(sources)
		hash := digest(encoded)
		pool := pools[hash]
		if pool == nil {
			pool = &liveOpcodeAuditPool{SHA256: hash, Count: len(sources)}
			pools[hash] = pool
			for _, source := range sources {
				sha := digest([]byte(source))
				if !known[sha] {
					pool.Uncovered = append(pool.Uncovered, sha)
					audit.Unknown[sha] = source
				}
			}
		}
		pool.Paths = append(pool.Paths, path)
	}
	for _, pool := range pools {
		sort.Strings(pool.Paths)
		audit.Pools = append(audit.Pools, *pool)
	}
	sort.Slice(audit.Pools, func(i, j int) bool { return audit.Pools[i].SHA256 < audit.Pools[j].SHA256 })
	if err := os.MkdirAll(filepath.Dir(out), 0700); err != nil {
		return err
	}
	if err := writeJSON(out, audit); err != nil {
		return err
	}
	fmt.Printf("Opcode workspace audit: %d JSON files, %d candidate files, %d distinct full/partial source pools, %d exact sources outside catalog, %d unreadable candidates\n", audit.JSONFiles, audit.CandidateFiles, len(audit.Pools), len(audit.Unknown), len(audit.Errors))
	return nil
}

func liveOpcodeWrapperHandlers(source string) ([]string, error) {
	if handlers, err := vm.ExtractHandlers(source); err == nil {
		return handlers, nil
	}
	program, err := parser.ParseFile(nil, "wrapper-opcodes.js", source, 0)
	if err != nil {
		return nil, err
	}
	pools := [][]string{}
	var visit func(ast.Node)
	visit = func(node ast.Node) {
		if call, ok := node.(*ast.NewExpression); ok && len(call.ArgumentList) > 0 {
			callee, ok := call.Callee.(*ast.Identifier)
			array, isArray := call.ArgumentList[0].(*ast.ArrayLiteral)
			if ok && callee.Name.String() == "Proxy" && isArray && len(array.Value) > 60 {
				handlers := []string{}
				for _, value := range array.Value {
					fn, ok := value.(*ast.FunctionLiteral)
					if !ok {
						handlers = nil
						break
					}
					handlers = append(handlers, source[int(fn.Idx0())-1:int(fn.Idx1())-1])
				}
				if len(handlers) > 0 {
					pools = append(pools, handlers)
				}
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			visit(child)
		}
	}
	visit(program)
	if len(pools) != 1 {
		return nil, fmt.Errorf("expected one wrapper handler Proxy array, found %d", len(pools))
	}
	return pools[0], nil
}
