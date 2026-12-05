package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func cipherProbes(unitsPath, out string) error {
	return cipherProbesRuntime(unitsPath, out, false)
}

func cipherProbesRuntime(unitsPath, out string, useGoja bool) error {
	started := time.Now()
	b, err := os.ReadFile(unitsPath)
	if err != nil {
		return err
	}
	var units []uint16
	if err = json.Unmarshal(b, &units); err != nil {
		return err
	}
	// JSON's numeric units retain the exact original compiler input, without
	// interpolating it into shell code or passing a rewritten helper as oracle.
	encoded, _ := json.Marshal(units)
	var script strings.Builder
	fmt.Fprintf(&script, `var originalUnits=%s,source="";for(var c of originalUnits)source+=String.fromCharCode(c);var factory=(new Function(source))(),exports=factory(),encrypt=exports[0],cases=[];function probe(name,key,iv,message,typed){try{var result=encrypt(typed?new Uint8Array(key):key,typed?new Uint8Array(iv):iv,typed?new Uint8Array(message):message);cases.push({name:name,key:key,iv:iv,message:message,result:result,typed:!!typed})}catch(e){cases.push({name:name,key:key,iv:iv,message:message,error:String(e)})}}`, encoded)
	script.WriteString(`
for(var variant=0;variant<3;variant++)for(var length of [0,1,2,7,8,9,15,16,17,31,32,33,39,40,41,127,128,129,255]){
 var key=[],iv=[],message=[];for(var i=0;i<16;i++)key.push(variant===0?0:variant===1?i:255-i);for(var i=0;i<8;i++)iv.push(variant===0?0:variant===1?i*31:255);for(var i=0;i<length;i++)message.push((i*17+3)&255);probe("bytes-"+variant+"-"+length,key,iv,message,false);if(length===41)probe("typed-"+variant,key,iv,message,true);
}

probe("short-key",[],[0,0,0,0,0,0,0,0],[]);probe("short-iv",new Array(16).fill(0),[],[]);probe("long-key",new Array(17).fill(0),new Array(8).fill(0),[]);probe("long-iv",new Array(16).fill(0),new Array(9).fill(0),[]);console.log(JSON.stringify({cases:cases}));`)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-cipher-probes.js")
	if err = os.WriteFile(path, []byte(script.String()), 0600); err != nil {
		return err
	}
	var result []byte
	runtime := "node"
	if useGoja {
		runtime = "goja"
		result, err = runGojaReference(script.String())
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		result, err = exec.CommandContext(ctx, "node", path).Output()
	}
	if err != nil {
		return err
	}
	if !json.Valid(result) {
		return fmt.Errorf("original cipher probe report is not JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "original-results.json"), result, 0600); err != nil {
		return err
	}
	manifest := map[string]any{"runtime": runtime, "started_utc": started.UTC().Format(time.RFC3339Nano), "elapsed_ms": time.Since(started).Milliseconds(), "original_units_sha256": digest(b), "script_sha256": digest([]byte(script.String())), "result_sha256": digest(result), "authority": "unmodified recovered runtime module, original Function factory, synthetic key/nonce/message inputs only"}
	if useGoja {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, dep := range info.Deps {
				if dep.Path == "github.com/dop251/goja" {
					manifest["runtime_version"] = dep.Version
				}
			}
		}
	}
	return writeJSON(filepath.Join(out, "manifest.json"), manifest)
}

func cipherProbesGoja(unitsPath, originalPath, out string) error {
	if err := cipherProbesRuntime(unitsPath, out, true); err != nil {
		return err
	}
	result, err := os.ReadFile(filepath.Join(out, "original-results.json"))
	if err != nil {
		return err
	}
	original, err := os.ReadFile(originalPath)
	if err != nil {
		return err
	}
	canonical := func(b []byte) ([]byte, error) {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		return json.Marshal(v)
	}
	a, err := canonical(result)
	if err != nil {
		return err
	}
	b, err := canonical(original)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) {
		return fmt.Errorf("goja original-module result differs from retained original vectors")
	}
	var report struct{ Cases []json.RawMessage }
	if err := json.Unmarshal(result, &report); err != nil {
		return err
	}
	if len(report.Cases) != 64 {
		return fmt.Errorf("expected all 64 original cipher vectors")
	}
	return writeJSON(filepath.Join(out, "goja-verification.json"), map[string]any{"runtime": "goja", "cases": len(report.Cases), "matches_retained_original_vectors": true, "goja_report_sha256": digest(result), "retained_report_sha256": digest(original), "scope": "original recovered module, synthetic byte inputs, no browser or CDP; retained vectors independently matched Go, Node and Frida"})
}

func verifyCipher(nodePath, fridaPath, out string) error {
	type vector struct {
		Name                     string
		Key, IV, Message, Result []byte
		Error                    string
		Typed                    bool
	}
	type report struct{ Cases []vector }
	load := func(path string) (report, []byte, error) {
		var r report
		b, err := os.ReadFile(path)
		if err != nil {
			return r, nil, err
		}
		err = json.Unmarshal(b, &r)
		return r, b, err
	}
	node, nodeBytes, err := load(nodePath)
	if err != nil {
		return err
	}
	frida, fridaBytes, err := load(fridaPath)
	if err != nil {
		return err
	}
	if len(node.Cases) != 64 || len(frida.Cases) != 64 {
		return fmt.Errorf("expected 64 cases from each original runtime")
	}
	n, _ := json.Marshal(node)
	f, _ := json.Marshal(frida)
	if !bytes.Equal(n, f) {
		return fmt.Errorf("Node and Frida original cipher observations differ")
	}
	success, errors, inverses := 0, 0, 0
	seen := make(map[string]bool)
	for _, c := range node.Cases {
		if c.Name == "" || seen[c.Name] {
			return fmt.Errorf("missing or repeated original case name")
		}
		seen[c.Name] = true
		got, err := vm.EncryptLivePayload(c.Key, c.IV, c.Message)
		if c.Error != "" {
			if err == nil || "Error: "+err.Error() != c.Error {
				return fmt.Errorf("case %s: error differs from original", c.Name)
			}
			errors++
			continue
		}
		if err != nil || !bytes.Equal(got, c.Result) {
			return fmt.Errorf("case %s: Go encryption differs from original", c.Name)
		}
		success++
		iv, message, err := vm.DecryptLivePayload(c.Key, c.Result)
		if err != nil || !bytes.Equal(iv, c.IV) || !bytes.Equal(message, c.Message) {
			return fmt.Errorf("case %s: derived inverse differs from original inputs", c.Name)
		}
		inverses++
	}
	if success != 60 || errors != 4 || inverses != 60 {
		return fmt.Errorf("unexpected original case distribution")
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{
		"node_original_sha256": digest(nodeBytes), "frida_original_sha256": digest(fridaBytes),
		"original_runtimes_agree": true, "go_encrypt_matches": success, "go_error_matches": errors,
		"derived_inverse_matches_original_inputs": inverses,
		"scope": "byte inputs only; synthetic vectors; no request reconstruction or server acceptance claim",
	})
}
