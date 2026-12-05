package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Call the observed original VM closures on synthetic numeric arrays only.
// Handler bodies are unchanged when this is run without -native-calls.
// Suppress instruction logging during the probes; retain the original functions,
// execution and output UTF-16 units rather than using a reconstructed oracle.
const liveDataFactoryProbe = `
var __factoryProbeStarted=performance.now();setTimeout(function runFactoryProbe(){var dispatch=__live.entryFunctions.get(114396),cases=[];if(!dispatch&&performance.now()-__factoryProbeStarted<14000){setTimeout(runFactoryProbe,100);return}if(dispatch){__live.probeActive="data-factory-bootstrap";try{Reflect.apply(dispatch,undefined,[[2,0,0]])}finally{__live.probeActive=undefined}}var decode=__live.entryFunctions.get(115255);if(!decode||!dispatch){__referencePost("/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind:"data-factory",missing:true,selected_observed:!!decode,dispatch_observed:!!dispatch})});return}
var inputs=[];for(var variant=0;variant<3;variant++)for(var length of [0,1,2,7,8,9,16,31,64,127]){var input=[variant===0?0:variant===1?65535:-1729,variant===0?0:variant===1?65535:2147483647];for(var i=0;i<length;i++)input.push((i*1777+33)&65535);inputs.push({name:"numeric-"+variant+"-"+length,input:input})}inputs.push({name:"empty",input:[]},{name:"one",input:[1]},{name:"negative",input:[-1,-1,1,2,3]},{name:"signed-boundaries",input:[2147483647,2147483648,-2147483648,4294967295,4294967296]},{name:"fractional",input:[1.5,2.25,3.5,-9.75]},{name:"large-finite",input:[1e100,-1e100,1e100,-1e100,3]});
var sealed=__live.sealed;__live.sealed=true;try{for(var test of inputs){var observed={name:test.name,input:test.input};for(var mode of ["selected","dispatch"]){try{var result=Reflect.apply(mode==="selected"?decode:dispatch,undefined,[mode==="selected"?test.input:[2].concat(test.input)]),units=[];if(typeof result!=="string"){observed[mode]={return_type:typeof result};continue}for(var i=0;i<result.length;i++)units.push(result.charCodeAt(i));observed[mode]={units:units}}catch(error){observed[mode]={error_name:error&&error.name||null}}}cases.push(observed)}}finally{__live.sealed=sealed}
__referencePost("/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind:"data-factory",synthetic:true,selected_entry:115255,dispatch_entry:114396,cases:cases})})},6000);
`

func buildDataFactoryProbe(tag int) (string, error) {
	if tag < 0 || tag > 2 {
		return "", fmt.Errorf("data-factory tag must be 0, 1 or 2")
	}
	entry := []int{114455, 114895, 115255}[tag]
	script := liveDataFactoryProbe
	for _, pair := range [][2]string{
		{"get(115255)", fmt.Sprintf("get(%d)", entry)},
		{"selected_entry:115255", fmt.Sprintf("selected_entry:%d", entry)},
		{"[[2,0,0]]", fmt.Sprintf("[[%d,0,0,33,1810]]", tag)},
		{"[2].concat(test.input)", fmt.Sprintf("[%d].concat(test.input)", tag)},
		{"synthetic:true,selected_entry:", "synthetic:true,tag:" + strconv.Itoa(tag) + ",selected_entry:"},
	} {
		if strings.Count(script, pair[0]) != 1 {
			return "", fmt.Errorf("data-factory probe marker not unique")
		}
		script = strings.Replace(script, pair[0], pair[1], 1)
	}
	return script, nil
}

type dataFactoryVector struct {
	Name               string
	Input              []float64
	Selected, Dispatch struct {
		Units      []uint16
		ErrorName  string `json:"error_name"`
		ReturnType string `json:"return_type"`
	}
}

func inspectDataFactory(path, out string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report struct {
		Kind               string
		Tag                *int
		Synthetic, Missing bool
		Selected           int `json:"selected_entry"`
		Dispatch           int `json:"dispatch_entry"`
		Cases              []dataFactoryVector
	}
	if err := json.Unmarshal(b, &report); err != nil {
		return err
	}
	tag := -1
	if report.Tag != nil {
		tag = *report.Tag
	} else if report.Selected == 115255 {
		tag = 2
	}
	if report.Kind != "data-factory" || !report.Synthetic || report.Missing || tag < 0 || tag > 2 || report.Selected != []int{114455, 114895, 115255}[tag] || report.Dispatch != 114396 || len(report.Cases) != 36 {
		return fmt.Errorf("original data-factory probe report is incomplete")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(filepath.Dir(path), "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		Source string `json:"source_sha256"`
		Hooks  bool   `json:"native_call_hooks"`
		Probes bool   `json:"synthetic_data_factory_probes"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	if manifest.Hooks || !manifest.Probes || manifest.Source != "9fd92d127eed8bbef45722d431f6d50306b5300ba0c4fefd75cde4f9bae9e88f" {
		return fmt.Errorf("unexpected original probe build or modified handler bodies")
	}
	seen := map[string]bool{}
	vectors := []map[string]any{}
	for _, c := range report.Cases {
		if c.Name == "" || seen[c.Name] {
			return fmt.Errorf("invalid data-factory case identity")
		}
		seen[c.Name] = true
		if c.Selected.Units == nil || c.Dispatch.Units == nil || c.Selected.ErrorName != "" || c.Dispatch.ErrorName != "" || c.Selected.ReturnType != "" || c.Dispatch.ReturnType != "" || !slices.Equal(c.Selected.Units, c.Dispatch.Units) {
			return fmt.Errorf("original selected/dispatch output disagreement: %s", c.Name)
		}
		vectors = append(vectors, map[string]any{"name": c.Name, "input": c.Input, "units": c.Selected.Units})
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(out, "synthetic-vectors.json"), map[string]any{"tag": tag, "source_sha256": manifest.Source, "original_report_sha256": digest(b), "cases": vectors}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "summary.json"), map[string]any{"tag": tag, "source_sha256": manifest.Source, "original_report_sha256": digest(b), "cases": len(vectors), "original_selected_dispatch_matches": len(vectors), "scope": "unchanged original VM handlers, observed closures, synthetic numeric arrays in controlled Chromium; selected branch only"})
}

func verifyDataFactory(path, out string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report struct {
		Tag   *int
		Cases []struct {
			Name  string
			Input []float64
			Units []uint16
		}
	}
	if err := json.Unmarshal(b, &report); err != nil {
		return err
	}
	if len(report.Cases) != 36 {
		return fmt.Errorf("expected all 36 original numeric-array vectors")
	}
	tag := 2
	if report.Tag != nil {
		tag = *report.Tag
	}
	for _, c := range report.Cases {
		got, err := vm.DecodeLiveData(append([]float64{float64(tag)}, c.Input...))
		if err != nil || !slices.Equal(got, c.Units) {
			return fmt.Errorf("data decoder differs from original: %s", c.Name)
		}
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"tag": tag, "original_vectors_sha256": digest(b), "go_matches": len(report.Cases), "scope": "numeric arrays and UTF-16 outputs, selected observed branch"})
}
