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
	cmd := exec.Command(node, "-")
	cmd.Stdin = bytes.NewReader(output.Bytes()) // stdin: Linux caps one argv string at 128 KiB
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("original probes failed: %v %s", err, data)
	}
	var result struct{ Passed bool }
	if err = json.Unmarshal(data, &result); err != nil || !result.Passed {
		t.Fatalf("invalid probe result: %s", data)
	}
}
