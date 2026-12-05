package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os/exec"
	"strings"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// TestFrameExperimentsMatchDecoder runs the Go-assembled programs through the
// original dispatcher and requires every executed PC to be an instruction
// boundary with the same opcode in the Go disassembly.
func TestFrameExperimentsMatchDecoder(t *testing.T) {
	image, err := vm.Load("../../source")
	if err != nil {
		t.Fatal(err)
	}
	var script bytes.Buffer
	if err := frames(image, "../../source", &script); err != nil {
		t.Fatal(err)
	}
	out, err := runGoja(script.String())
	if err != nil {
		t.Fatalf("frame experiments failed in goja: %v %s", err, out)
	}
	checkFrameReport(t, image, []byte(out))
	if node, err := exec.LookPath("node"); err == nil {
		cmd := exec.Command(node, "-")
		cmd.Stdin = strings.NewReader(script.String()) // stdin: Linux caps one argv string at 128 KiB
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("frame experiments failed in node: %v %s", err, data)
		}
		checkFrameReport(t, image, data)
	}
}

// TestHandlerCasesCoverEveryPrimitiveHandler requires a case through the
// original U for every primitive handler, with at least one literal decoded
// by the tagged reader G in each handler that has a tagged operand slot.
func TestHandlerCasesCoverEveryPrimitiveHandler(t *testing.T) {
	image, err := vm.Load("../../source")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := handlerCases(image)
	if err != nil {
		t.Fatal(err)
	}
	covered, literal := map[int]int{}, map[int]bool{}
	for _, c := range cases {
		covered[c.Opcode]++
		literal[c.Opcode] = literal[c.Opcode] || c.TaggedLiteral
	}
	for _, op := range vm.PureOpcodes() {
		if covered[op] < 10 {
			t.Errorf("op%d has %d cases", op, covered[op])
		}
		hasTagged := false
		for _, k := range image.Handlers[op].Reads {
			hasTagged = hasTagged || k == "value"
		}
		if hasTagged && !literal[op] {
			t.Errorf("op%d: no case decodes a literal through G", op)
		}
	}
}

// TestEveryHandlerExecutesInOriginalCode requires the original-code runs
// (through the real dispatch Proxy) to execute all 87 handlers, and the
// past-end dispatch to surface as a catchable TypeError inside the VM.
func TestEveryHandlerExecutesInOriginalCode(t *testing.T) {
	image, err := vm.Load("../../source")
	if err != nil {
		t.Fatal(err)
	}
	var script bytes.Buffer
	if err := frames(image, "../../source", &script); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script.String(), "new Proxy(") {
		t.Fatal("harness does not use the original dispatch Proxy trap")
	}
	out, err := runGoja(script.String())
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	var report struct {
		Cases []struct {
			Name   string `json:"name"`
			Passed bool   `json:"passed"`
			Trace  []struct {
				Op int `json:"op"`
			} `json:"trace"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	pastEnd := false
	for _, c := range report.Cases {
		for _, s := range c.Trace {
			seen[s.Op] = true
		}
		pastEnd = pastEnd || (c.Name == "dispatch_past_end_throws_into_vm" && c.Passed)
	}
	for op := range 87 {
		if !seen[op] {
			t.Errorf("handler %d (%s) never executed by original code", op, image.Handlers[op].Name)
		}
	}
	if !pastEnd {
		t.Error("missing or failing dispatch_past_end_throws_into_vm")
	}
}

func checkFrameReport(t *testing.T, image *vm.Image, data []byte) {
	t.Helper()
	var report struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Name     string            `json:"name"`
			Passed   bool              `json:"passed"`
			Skipped  string            `json:"skipped"`
			Before   map[string]string `json:"before"`
			Failures []string          `json:"failures"`
			Trace    []struct {
				PC int `json:"pc"`
				Op int `json:"op"`
			} `json:"trace"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("invalid report: %v %s", err, data)
	}
	cases, err := allFrameCases(image)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Cases) != len(cases) {
		t.Fatalf("got %d results for %d cases", len(report.Cases), len(cases))
	}
	for i, c := range report.Cases {
		if !c.Passed {
			t.Errorf("%s: %v", c.Name, c.Failures)
		}
		// Compare the original runtime's raw numeric bits with the Go
		// expectation. Decimal String output is not an exact numeric oracle.
		if c.Skipped == "" {
			for key, value := range cases[i].Expect {
				var number float64
				switch v := value.(type) {
				case int:
					number = float64(v)
				case int64:
					number = float64(v)
				case float64:
					number = v
				default:
					continue
				}
				want := fmt.Sprintf("%016x", math.Float64bits(number))
				if got := c.Before["binary64:"+key]; got != want {
					t.Errorf("%s/%s: original binary64=%s Go=%s", c.Name, key, got, want)
				}
			}
		}
		img := image.WithProgram(vm.Program{Ints: cases[i].Words, StringTable: ptr(frameTable)})
		ins, err := img.Disassemble(0, len(cases[i].Words))
		if err != nil {
			t.Fatalf("%s: Go decoder rejects experiment: %v", c.Name, err)
		}
		at := map[int]int{}
		for _, in := range ins {
			at[in.PC] = in.Opcode
		}
		for _, step := range c.Trace {
			if op, ok := at[step.PC]; !ok || op != step.Op {
				t.Errorf("%s: runtime executed op %d at %d; Go decoded %d (boundary=%v)", c.Name, step.Op, step.PC, op, ok)
			}
		}
	}
}

func ptr(s string) *string { return &s }

// Promise callbacks must really execute after the synchronous U invocation;
// merely returning a pending Promise or checking only its executor is not
// evidence of continuation behavior. This also guards serial case isolation.
func TestContinuationExperimentsObserveMicrotasks(t *testing.T) {
	image, err := vm.Load("../../source")
	if err != nil {
		t.Fatal(err)
	}
	var script bytes.Buffer
	if err := frames(image, "../../source", &script); err != nil {
		t.Fatal(err)
	}
	output, err := runGoja(script.String())
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Name          string `json:"name"`
			Checkpoints   int    `json:"checkpoints"`
			Before, After map[string]string
			Trace         []struct {
				Phase string `json:"phase"`
			}
		} `json:"cases"`
	}
	if err = json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}
	if !report.Passed {
		t.Fatal("original-code experiment failed")
	}
	observed := 0
	for _, c := range report.Cases {
		if c.Checkpoints == 0 {
			continue
		}
		observed++
		if len(c.Before) == 0 || len(c.After) == 0 {
			t.Errorf("%s did not record both phases", c.Name)
		}
		ran := false
		for _, s := range c.Trace {
			ran = ran || s.Phase == "microtask"
		}
		if !ran {
			t.Errorf("%s never entered original U from a Promise job", c.Name)
		}
	}
	if observed != 11 {
		t.Fatalf("observed %d Promise experiments, want 11", observed)
	}
}
