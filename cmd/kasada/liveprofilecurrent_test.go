package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestLiveCurrentDecoderMatchesOriginal(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dir := "evidence/2026-10-22/fp-current/baseline"
	source, err := os.ReadFile(filepath.Join(dir, "ips.js"))
	if os.IsNotExist(err) {
		t.Skip("fresh delivery unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "solve.json"))
	if err != nil {
		t.Fatal(err)
	}
	var acquisition struct {
		Steps []struct {
			Name       string
			ObservedAt string `json:"observed_at"`
		}
	}
	if err := json.Unmarshal(raw, &acquisition); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	for _, step := range acquisition.Steps {
		if step.Name == "fp" {
			at, err = time.Parse(time.RFC3339Nano, step.ObservedAt)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if at.IsZero() {
		t.Fatal("capture clock unavailable")
	}
	profiles, err := vm.DeriveLiveDecoderProfile(string(source))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := vm.BruteForceLiveDelayedKey(string(source), profiles[0])
	if err != nil || len(keys) != 1 {
		t.Fatalf("handler-key recovery: %d candidates, %v", len(keys), err)
	}
	const tail = "m(I)})();"
	if strings.Count(string(source), tail) != 1 {
		t.Fatal("unique original application entrypoint absent")
	}
	probe := fmt.Sprintf(`
var __setter=u["\u0000kpset"];if(typeof __setter!=="function")throw new Error("setter absent");__setter(%d);
var __handlers=[];for(var __i=0;__i<%d;__i++)__handlers.push(Function.prototype.toString.call(u[__i]));
var __strings=Object.keys(P).filter(function(k){return typeof P[k]==="string"});if(__strings.length!==1)throw new Error("table is not unique");
var __table=P[__strings[0]],__units=[];for(var __j=0;__j<__table.length;__j++)__units.push(__table.charCodeAt(__j));
var __tags=[];for(var __tag of g){var __ptr=[0],__value=U([__tag,1,65,0,0],__ptr,g,function(n,p){return "A".repeat(n)});__tags.push({tag:__tag,type:typeof __value,value:String(__value),consumed:__ptr[0]})}
console.log(JSON.stringify({program:t,table_units:__units,handlers:__handlers,tags:__tags}));})();`, keys[0], profiles[0].PoolCount)
	// Execute the original prelude and pool only. Clock and declared browser
	// boundaries are controlled; the application invocation is omitted.
	shims := fmt.Sprintf(live904GojaShims, at.UnixMilli()) +
		`var KPSDK={now:function(){return 0}};globalThis.fetch=function(){return Promise.resolve({ok:true,status:200,text:function(){return Promise.resolve("")}})};`
	script := shims + strings.Replace(string(source), tail, probe, 1)
	out := os.Getenv("LIVE_PROFILE_EVIDENCE")
	if out == "" {
		out = t.TempDir()
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "original-decoder.js")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "node", path)
	result, err := command.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node.stderr"), failure.Stderr, 0600)
		}
		t.Fatalf("original decoder Node failed: %v; diagnostics in %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(out, "node.json"), result, 0600); err != nil {
		t.Fatal(err)
	}
	gojaResult, err := runGojaReference(script)
	if err != nil {
		t.Fatalf("original decoder goja: %v", err)
	}
	if err := os.WriteFile(filepath.Join(out, "goja.json"), gojaResult, 0600); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gojaResult)) != strings.TrimSpace(string(result)) {
		t.Fatal("Node/goja original decoder observations differ")
	}
	var oracle struct {
		Program    []int64  `json:"program"`
		TableUnits []uint16 `json:"table_units"`
		Handlers   []string `json:"handlers"`
		Tags       []struct {
			Tag         int64
			Type, Value string
		} `json:"tags"`
	}
	if err := json.Unmarshal(result, &oracle); err != nil {
		t.Fatal(err)
	}
	var tags vm.LiveOperandTags
	for _, tag := range oracle.Tags {
		switch {
		case tag.Type == "string":
			tags.String = tag.Tag
		case tag.Type == "number":
			tags.Double = tag.Tag
		case tag.Value == "null":
			tags.Null = tag.Tag
		case tag.Type == "undefined":
			tags.Undefined = tag.Tag
		case tag.Value == "true":
			tags.True = tag.Tag
		case tag.Value == "false":
			tags.False = tag.Tag
		default:
			t.Fatalf("unclassified original tag: %+v", tag)
		}
	}
	var chosen *vm.LiveDecoderProfile
	for _, profile := range profiles {
		if profile.Tags == tags {
			copy := profile
			chosen = &copy
		}
	}
	if chosen == nil {
		t.Fatalf("probed original tags absent from derived candidates: %+v", tags)
	}
	extraction, err := vm.ExtractLiveProfileScript(string(source), at, keys[0], *chosen)
	if err != nil {
		t.Fatal(err)
	}
	if !equalInt64(extraction.Program.Ints, oracle.Program) ||
		vm.UTF16String(oracle.TableUnits) != *extraction.Program.StringTable ||
		!equalStrings(extraction.Handlers, oracle.Handlers) {
		t.Fatal("Go extraction differs from original decoder")
	}
	if err := writeJSON(filepath.Join(out, "extraction.json"), extraction); err != nil {
		t.Fatal(err)
	}
	unsupported := []string{}
	for _, handler := range extraction.Handlers {
		if _, ok := vm.CompileLiveHandler(handler); !ok {
			unsupported = append(unsupported, handler)
		}
	}
	if err := writeJSON(filepath.Join(out, "unsupported.json"), unsupported); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(out, "verification.json"), map[string]any{
		"source_sha256": digest(source), "script_sha256": digest([]byte(script)), "at": at,
		"profile": chosen, "handler_key": keys[0], "original_tag_probes": oracle.Tags,
		"program_words": len(oracle.Program), "table_units": len(oracle.TableUnits), "handlers": len(oracle.Handlers),
		"program_match": true, "table_match": true, "handlers_match": true,
		"node_goja_identical":  true,
		"unsupported_handlers": len(unsupported),
		"scope":                "Original prelude/pool with fixed clock and declared host shims; no application or network execution.",
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("original decoder matches: %d words, %d units, %d handlers; unsupported execution plans %d", len(oracle.Program), len(oracle.TableUnits), len(oracle.Handlers), len(unsupported))
}
