package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIReports(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"xref", "-source", "../../source", "-query", "fetch"}, &output); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(output.Bytes()) {
		t.Fatal("CLI produced invalid JSON")
	}
}

func TestFailedAnalysisPreservesExistingOutput(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "report.json")
	input := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(output, []byte("existing report"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, []byte(`[999]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"analyze", "-source", "../../source", "-program", input, "-out", output}, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted malformed program")
	}
	data, err := os.ReadFile(output)
	if err != nil || string(data) != "existing report" {
		t.Fatalf("failed analysis overwrote output: %q %v", data, err)
	}
}
