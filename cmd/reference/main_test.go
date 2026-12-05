package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"
)

func TestCLIOriginalRuntimeProbe(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"probe", "-source", "../../source"}, &output); err != nil {
		t.Fatal(err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("optional Node reference unavailable")
	}
	data, err := exec.Command(node, "-e", output.String()).CombinedOutput()
	if err != nil {
		t.Fatalf("original probes failed: %v %s", err, data)
	}
	var result struct{ Passed bool }
	if err = json.Unmarshal(data, &result); err != nil || !result.Passed {
		t.Fatalf("invalid probe result: %s", data)
	}
}
