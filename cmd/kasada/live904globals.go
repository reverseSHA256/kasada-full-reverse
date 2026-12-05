package main

// The 904 program sweeps the global object for standard constructors and host
// objects to decide whether it is running in a real browser. The Go realm has
// to expose the same surface or the fingerprint diverges from the oracle's.
//
// This probe asks the ORIGINAL engine for the shape of each name the realm-gap
// harvest reported absent, then generates the Go install table from the answer.
// Node-only names are marked so a later Chrome profile can drop them: matching
// the Node oracle proves the VM port, but an accepted body needs Chrome's
// surface, and the two are not the same set.
import (
	"context"
	"encoding/json"
	"fmt"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Names Node has and a browser does not; kept out of any browser profile.
var live904NodeOnlyGlobals = map[string]bool{
	"process": true, "fs": true, "Buffer": true, "setImmediate": true,
	"clearImmediate": true, "global": true, "require": true, "module": true,
	"exports": true, "__dirname": true, "__filename": true,
}

const live904GlobalShapeHarness = `(function(){
var names=NAMES.slice(), rows=[];
// Enumerable globals are themselves a fingerprint signal: the program counts
// "for (var k in window)". Add every enumerable own global name so the Go realm
// can reproduce the set, not just the names the program reads by identifier.
var enumOrder=[];
for (var k in globalThis) { enumOrder.push(k); if (names.indexOf(k) < 0) names.push(k) }
for (var name of names) {
  if (!(name in globalThis)) { rows.push({name:name,present:false}); continue }
  var v;
  try { v = globalThis[name] } catch (e) { rows.push({name:name,present:true,unreadable:true}); continue }
  var row={name:name,present:true,type:typeof v};
  var d=Object.getOwnPropertyDescriptor(globalThis,name);
  row.enumerable=d?!!d.enumerable:false;
  row.writable=d?!!d.writable:false;
  row.configurable=d?!!d.configurable:false;
  row.accessor=d?!("value" in d):false;
  row.order=enumOrder.indexOf(name);
  if (typeof v === "function") {
    row.fname=v.name; row.flength=v.length;
    try { Reflect.construct(function(){}, [], v); row.ctor=true } catch (e) { row.ctor=false }
    try { row.proto=typeof v.prototype } catch (e) { row.proto="unreadable" }
  } else if (typeof v === "object" && v !== null) {
    row.tag=Object.prototype.toString.call(v);
  }
  rows.push(row);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:rows};
if(typeof __shapeReport==="function")__shapeReport(report);else console.log(JSON.stringify(report));})();`

type live904GlobalShape struct {
	Name       string `json:"name"`
	Enumerable bool   `json:"enumerable"`
	Writable   bool   `json:"writable"`
	Config     bool   `json:"configurable"`
	Accessor   bool   `json:"accessor"`
	Order      int    `json:"order"`
	Present    bool   `json:"present"`
	Unreadable bool   `json:"unreadable"`
	Type       string `json:"type"`
	FName      string `json:"fname"`
	FLength    int    `json:"flength"`
	Ctor       bool   `json:"ctor"`
	Proto      string `json:"proto"`
	Tag        string `json:"tag"`
}

// live904GlobalShapeProbes reads the absent-name list from a realm-gap harvest,
// asks Node (and goja) for each name's shape, and generates the Go table.
func live904GlobalShapeProbes(reference, out string) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var harvest struct {
		Absent []struct {
			Name string `json:"name"`
		} `json:"absent"`
	}
	if err = json.Unmarshal(b, &harvest); err != nil {
		return err
	}
	names := []string{}
	for _, row := range harvest.Absent {
		if row.Name == "__proto__" {
			// Reached through Object.prototype's accessor, not a global.
			continue
		}
		names = append(names, row.Name)
	}
	sort.Strings(names)
	encoded, err := json.Marshal(names)
	if err != nil {
		return err
	}
	js := strings.Replace(live904GlobalShapeHarness, "NAMES", string(encoded), 1)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-global-shapes.js")
	if err = os.WriteFile(script, []byte(js), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node global shapes: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("global shape probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(js)
	if err != nil {
		return fmt.Errorf("original goja global shapes: %w", err)
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), gojaOut, 0600); err != nil {
		return err
	}
	var report struct {
		Results []live904GlobalShape `json:"results"`
	}
	if err = json.Unmarshal(nodeOut, &report); err != nil {
		return err
	}
	present := []live904GlobalShape{}
	for _, row := range report.Results {
		if row.Present && !row.Unreadable {
			present = append(present, row)
		}
	}
	// Enumerable globals first, in the ORIGINAL for-in order: the program reads
	// that list by index, so the order is part of the fingerprint.
	sort.SliceStable(present, func(i, j int) bool {
		a, b := present[i], present[j]
		if (a.Order >= 0) != (b.Order >= 0) {
			return a.Order >= 0
		}
		if a.Order >= 0 && b.Order >= 0 {
			return a.Order < b.Order
		}
		return a.Name < b.Name
	})
	var code strings.Builder
	code.WriteString("// Code generated by -mode live904-global-shape-probes; DO NOT EDIT.\n" +
		"// Shapes observed in the ORIGINAL Node oracle for the globals the 904\n" +
		"// program sweeps. nodeOnly marks names a real browser does not have.\n" +
		"package main\n\ntype live904GlobalEntry struct {\n\tName       string\n\tKind       string\n\tFuncName   string\n\tLength     int\n\tTag        string\n\tEnumerable bool\n\tWritable   bool\n\tConfig     bool\n\tOrder      int\n\tNodeOnly   bool\n}\n\n" +
		"var live904GlobalEntries = []live904GlobalEntry{\n")
	for _, row := range present {
		tag := row.Tag
		if strings.HasPrefix(tag, "[object ") && strings.HasSuffix(tag, "]") {
			tag = strings.TrimSuffix(strings.TrimPrefix(tag, "[object "), "]")
		}
		fmt.Fprintf(&code, "\t{Name: %q, Kind: %q, FuncName: %q, Length: %d, Tag: %q, Enumerable: %t, Writable: %t, Config: %t, Order: %d, NodeOnly: %t},\n",
			row.Name, row.Type, row.FName, row.FLength, tag, row.Enumerable, row.Writable, row.Config,
			row.Order, live904NodeOnlyGlobals[row.Name])
	}
	code.WriteString("}\n")
	formatted, err := format.Source([]byte(code.String()))
	if err != nil {
		return err
	}
	if err = os.WriteFile("cmd/kasada/live904globalsdata.go", formatted, 0600); err != nil {
		return err
	}
	kinds := map[string]int{}
	nodeOnly := 0
	for _, row := range present {
		kinds[row.Type]++
		if live904NodeOnlyGlobals[row.Name] {
			nodeOnly++
		}
	}
	fmt.Printf("904 global shapes: %d requested, %d present in Node, kinds %v, node-only %d\n",
		len(names), len(present), kinds, nodeOnly)
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"reference": reference, "script_sha256": digest([]byte(js)),
		"node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"requested": len(names), "present_in_node": len(present), "kinds": kinds, "node_only": nodeOnly,
		"limitation": "Existence, typeof, function name/length/constructibility and toStringTag only. " +
			"A name the program actually calls needs its real behaviour, which the step comparison will surface.",
	})
}
