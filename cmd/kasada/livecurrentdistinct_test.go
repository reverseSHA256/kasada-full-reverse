package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
)

func TestLiveCurrentDistinctOriginalHandlersAndCipher(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	extractionRaw, err := os.ReadFile("evidence/2026-10-22/fp-current/decoder/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("current delivery unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var extraction struct {
		Handlers []string `json:"handlers"`
	}
	if err = json.Unmarshal(extractionRaw, &extraction); err != nil {
		t.Fatal(err)
	}
	wanted := []struct {
		name, fragment string
	}{
		{"keyinput", `"keyinput"`},
		{"program-splice", "splice.apply"},
		{"activeModel", `"activeModel"`},
		{"process-probe", `"Function('return process')()"`},
	}
	selected := map[string]string{}
	for _, target := range wanted {
		for _, source := range extraction.Handlers {
			if strings.Contains(source, target.fragment) {
				if selected[target.name] != "" {
					t.Fatalf("multiple current handlers contain %q", target.fragment)
				}
				selected[target.name] = source
			}
		}
		if selected[target.name] == "" {
			t.Fatalf("current handler containing %q is absent", target.fragment)
		}
	}
	latestRaw, latestErr := os.ReadFile("evidence/2026-10-22/fp-live-all184-host-1/opcodes-layout/opcode-map.json")
	if latestErr == nil {
		var latest struct {
			Entries []struct {
				Source string `json:"source"`
			} `json:"entries"`
		}
		if err = json.Unmarshal(latestRaw, &latest); err != nil {
			t.Fatal(err)
		}
		for _, entry := range latest.Entries {
			if strings.Contains(entry.Source, `"module"`) && strings.Contains(entry.Source, "[0]=e(n)") {
				selected["module-record"] = entry.Source
			}
			if strings.Contains(entry.Source, `"execSync"`) {
				selected["execSync"] = entry.Source
			}
		}
		if selected["module-record"] == "" || selected["execSync"] == "" {
			t.Fatal("fresh delivery's two distinct handlers are absent")
		}
	} else if !os.IsNotExist(latestErr) {
		t.Fatal(latestErr)
	}
	rotatedRaw, rotatedErr := os.ReadFile("evidence/2026-10-22/fp-live-proxyfix-host-9/opcodes-layout/opcode-map.json")
	if rotatedErr == nil {
		var rotated struct {
			Entries []struct {
				Source string `json:"source"`
			} `json:"entries"`
		}
		if err = json.Unmarshal(rotatedRaw, &rotated); err != nil {
			t.Fatal(err)
		}
		for _, entry := range rotated.Entries {
			if strings.Contains(entry.Source, `"secureStorage.get"`) {
				selected["secureStorage.get"] = entry.Source
			}
		}
		if selected["secureStorage.get"] == "" {
			t.Fatal("fresh rotation's secureStorage.get handler is absent")
		}
	} else if !os.IsNotExist(rotatedErr) {
		t.Fatal(rotatedErr)
	}

	replayRaw, err := os.ReadFile("evidence/2026-10-22/fp-layout/replay/kasada-vm-replay.json")
	if err != nil {
		t.Fatal(err)
	}
	currentCipher := currentCipherBody(t, replayRaw)
	canonicalRaw, err := os.ReadFile("vm/liveciphermodule_source.go")
	if err != nil {
		t.Fatal(err)
	}
	canonicalCipher := goStringConstant(t, string(canonicalRaw), "const liveCipherFactoryBody = ")

	handlerJSON, _ := json.Marshal(selected)
	canonicalJSON, _ := json.Marshal(canonicalCipher)
	currentJSON, _ := json.Marshal(currentCipher)
	script := fmt.Sprintf(`
var handlers=%s;
function runHandler(name,source){
 var log=[],cursor=0,values=[],output,n={r:[4]},environment=[null,null,null,null],scope={scope:true};
 function read(){log.push("read:"+cursor);return values[cursor++];}
 function store(_n,value){log.push("store");output=value;}
 function getScope(){log.push("scope");return scope;}
 if(name==="keyinput")values=[{keyinput:"answer"}];
	if(name==="secureStorage.get")values=[{"secureStorage.get":"answer"}];
 if(name==="program-splice"){environment[2]=[0,1,2,3,4,5];environment[3]=[7,8];}
 if(name==="activeModel"||name==="module-record")values=[91,"payload"];
 if(name==="process-probe"||name==="execSync")values=["9",-7,false];
 (0,eval)("("+source+")")(n,read,store,getScope,environment,environment);
 if(name==="program-splice")return {log:log,pc:n.r[0],program:environment[2]};
 if(name==="activeModel"||name==="module-record")return {log:log,pc:n.r[0],keys:Object.keys(output),l:output.l,V:output.V,scope_identity:output.c===scope};
 return {log:log,output:output};
}
var handlerResults={};Object.keys(handlers).forEach(function(name){handlerResults[name]=runHandler(name,handlers[name]);});
var canonicalBody=%s,currentBody=%s;
function cipher(body,key,iv,message){return Function(body)()()[0](key,iv,message);}
var cipherInputs=[
 {key:Array.from({length:16},function(_,i){return i;}),iv:Array.from({length:8},function(_,i){return 31-i;}),message:[]},
 {key:Array.from({length:16},function(_,i){return 255-i*7&255;}),iv:[0,1,2,3,4,5,6,7],message:[9]},
 {key:Array.from({length:16},function(_,i){return i*13&255;}),iv:[255,128,64,32,16,8,4,2],message:Array.from({length:31},function(_,i){return i*17&255;})}
];
var cipherResults=cipherInputs.map(function(input){var canonical=cipher(canonicalBody,input.key,input.iv,input.message),current=cipher(currentBody,input.key,input.iv,input.message);return {canonical:canonical,current:current,equal:JSON.stringify(canonical)===JSON.stringify(current)};});
JSON.stringify({handlers:handlerResults,cipher:cipherResults});`, handlerJSON, canonicalJSON, currentJSON)

	gojaResult, err := goja.New().RunString(script)
	if err != nil {
		t.Fatal(err)
	}
	gojaBytes := []byte(gojaResult.String())
	checkCurrentDistinctOriginalResult(t, gojaBytes)

	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("Node is required for current-original differential evidence: ", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-")
	// Construct the Node program without modifying any handler or cipher source.
	nodeScript := strings.TrimSuffix(script, "JSON.stringify({handlers:handlerResults,cipher:cipherResults});") +
		"console.log(JSON.stringify({handlers:handlerResults,cipher:cipherResults}));\n"
	cmd.Stdin = strings.NewReader(nodeScript)
	nodeBytes, err := cmd.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Fatalf("Node: %v: %s", err, failure.Stderr)
		}
		t.Fatal(err)
	}
	checkCurrentDistinctOriginalResult(t, nodeBytes)
	if strings.TrimSpace(string(nodeBytes)) != string(gojaBytes) {
		t.Fatal("Node/goja current-original observations differ")
	}

	if out := os.Getenv("LIVE_CURRENT_DISTINCT_EVIDENCE"); out != "" {
		if err := os.MkdirAll(out, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "original-comparisons.js"), []byte(nodeScript), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "goja.json"), gojaBytes, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "node.json"), nodeBytes, 0600); err != nil {
			t.Fatal(err)
		}
		version, err := exec.CommandContext(ctx, node, "--version").Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
			"extraction_sha256": digest(extractionRaw), "replay_sha256": digest(replayRaw),
			"latest_opcode_map_sha256":       digest(latestRaw),
			"canonical_cipher_source_sha256": digest([]byte(canonicalCipher)), "current_cipher_source_sha256": digest([]byte(currentCipher)),
			"script_sha256": digest([]byte(nodeScript)), "handler_slots": map[string]int{"keyinput": 23, "program_splice": 26, "activeModel": 147, "process_probe": 159},
			"engines": []string{"goja (go.mod pin)", "Node " + strings.TrimSpace(string(version))}, "raw_engine_observations_identical": true,
			"scope": "Unmodified current decoded handlers on controlled host values, plus unmodified established/current dynamic cipher bodies on three byte vectors.",
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func currentCipherBody(t *testing.T, replay []byte) string {
	t.Helper()
	var report struct {
		VMMeta struct {
			CandidateRuns []struct {
				ProbeError string `json:"probe_error"`
			} `json:"candidate_runs"`
		} `json:"vm_meta"`
	}
	if err := json.Unmarshal(replay, &report); err != nil {
		t.Fatal(err)
	}
	for _, run := range report.VMMeta.CandidateRuns {
		marker := `, body `
		at := strings.LastIndex(run.ProbeError, marker)
		if at < 0 || !strings.HasSuffix(run.ProbeError, ")") {
			continue
		}
		body, err := strconv.Unquote(strings.TrimSuffix(run.ProbeError[at+len(marker):], ")"))
		if err == nil && strings.HasPrefix(body, "return (function(){function t(") {
			return body
		}
	}
	t.Fatal("current cipher body is absent from the original VM boundary report")
	return ""
}

func goStringConstant(t *testing.T, source, prefix string) string {
	t.Helper()
	at := strings.Index(source, prefix)
	if at < 0 {
		t.Fatalf("Go string constant %q is absent", prefix)
	}
	quoted := strings.TrimSpace(source[at+len(prefix):])
	value, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func checkCurrentDistinctOriginalResult(t *testing.T, data []byte) {
	t.Helper()
	var result struct {
		Handlers map[string]map[string]any `json:"handlers"`
		Cipher   []struct {
			Canonical, Current []int
			Equal              bool
		} `json:"cipher"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if (len(result.Handlers) != 4 && len(result.Handlers) != 6 && len(result.Handlers) != 7) || len(result.Cipher) != 3 {
		t.Fatalf("incomplete current-original result: %s", data)
	}
	want := map[string]map[string]any{
		"keyinput":       {"log": []any{"read:0", "store"}, "output": "answer"},
		"program-splice": {"log": []any{}, "pc": float64(5), "program": []any{float64(0), float64(1), float64(2), float64(3), float64(7), float64(8), float64(4), float64(5)}},
		"activeModel":    {"log": []any{"read:0", "scope", "read:1", "store"}, "pc": float64(91), "keys": []any{"l", "V", "c"}, "l": "activeModel", "V": "payload", "scope_identity": true},
		"process-probe":  {"log": []any{"read:0", "read:1", "read:2", "store"}, "output": "Function('return process')()9-7false"},
	}
	if _, ok := result.Handlers["secureStorage.get"]; ok {
		want["secureStorage.get"] = map[string]any{"log": []any{"read:0", "store"}, "output": "answer"}
	}
	if _, ok := result.Handlers["module-record"]; ok {
		want["module-record"] = map[string]any{"log": []any{"read:0", "scope", "read:1", "store"}, "pc": float64(91), "keys": []any{"l", "V", "c"}, "l": "module", "V": "payload", "scope_identity": true}
		want["execSync"] = map[string]any{"log": []any{"read:0", "read:1", "read:2", "store"}, "output": "execSync9-7false"}
	}
	for name, expected := range want {
		if !reflect.DeepEqual(result.Handlers[name], expected) {
			t.Fatalf("%s original observation = %#v, want %#v", name, result.Handlers[name], expected)
		}
	}
	for i, row := range result.Cipher {
		if !row.Equal || !reflect.DeepEqual(row.Canonical, row.Current) || len(row.Current) < 16 {
			t.Fatalf("current cipher vector %d differs from established source", i)
		}
	}
}
