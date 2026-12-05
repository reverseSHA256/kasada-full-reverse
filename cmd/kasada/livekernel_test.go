package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestKernelOracleRejectsUnrecordedDifferences(t *testing.T) {
	b, err := os.ReadFile("../../vm/testdata/livekernel-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Inputs  []liveKernelCase
		Results []map[string]any
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(fixture.Inputs))
	for i, c := range fixture.Inputs {
		names[i] = c.Name
	}
	makeReports := func() map[string][]byte {
		reports := map[string][]byte{}
		for _, runtime := range []string{"node", "goja", "frida"} {
			for _, variant := range []string{"baseline", "traced"} {
				b, _ := json.Marshal(fixture.Results)
				var results []map[string]any
				_ = json.Unmarshal(b, &results)
				if variant == "baseline" {
					for _, result := range results {
						result["steps"] = []any{}
					}
				}
				b, _ = json.Marshal(map[string]any{"results": results})
				reports[runtime+"-"+variant+".json"] = b
			}
		}
		return reports
	}
	if _, err = matchingLiveKernelReports(makeReports(), names); err != nil {
		t.Fatal(err)
	}
	for _, runtime := range []string{"node", "goja", "frida"} {
		for _, variant := range []string{"baseline", "traced"} {
			name := runtime + "-" + variant + ".json"
			for _, field := range []string{"name", "equivalent", "baseline", "traced", "steps", "unobserved"} {
				for _, mutation := range []string{"replace", "delete"} {
					t.Run(name+"/"+field+"/"+mutation, func(t *testing.T) {
						reports := makeReports()
						var report struct{ Results []map[string]any }
						_ = json.Unmarshal(reports[name], &report)
						if mutation == "replace" {
							report.Results[0][field] = "unrecorded"
						} else {
							if field == "unobserved" {
								return
							}
							delete(report.Results[0], field)
						}
						reports[name], _ = json.Marshal(map[string]any{"results": report.Results})
						if _, err := matchingLiveKernelReports(reports, names); err == nil {
							t.Fatal("accepted changed original field")
						}
					})
				}
			}
			if variant == "traced" {
				for _, field := range []string{"pc", "opcode", "frame", "source", "reads", "halt", "error", "lookup_error", "next_pc", "frame_after", "unobserved"} {
					t.Run(name+"/step/"+field, func(t *testing.T) {
						reports := makeReports()
						var report struct{ Results []map[string]any }
						_ = json.Unmarshal(reports[name], &report)
						step := report.Results[0]["steps"].([]any)[0].(map[string]any)
						step[field] = "unrecorded"
						reports[name], _ = json.Marshal(map[string]any{"results": report.Results})
						if _, err := matchingLiveKernelReports(reports, names); err == nil {
							t.Fatal("accepted changed trace field")
						}
					})
				}
			}
		}
	}
}
