package vm

import (
	"context"
	"encoding/json"
	"testing"
)

func TestBuildHeaders(t *testing.T) {
	in := CDInputs{CT: "0123456789ABCDEFrest", Config: WorkSpec{QDW: 10, XQN: 2}, ST: 1760000000000, RST: 1760000000137, Now: 1760000001000, PerfStart: 5, PerfEnd: 5.0123456, ID: "0123456789abcdef0123456789abcdef", CryptoEnabled: true, Method: "post"}
	h, err := BuildHeaders(context.Background(), in, "hvalue")
	if err != nil {
		t.Fatal(err)
	}
	var cd CD
	if err = json.Unmarshal([]byte(h["x-kpsdk-cd"]), &cd); err != nil {
		t.Fatal(err)
	}
	if h["x-kpsdk-v"] != "j-1.2.522" || cd.D != 137 || cd.WorkTime != 1760000000863 || cd.Duration != 0.012 || len(cd.Answers) != 2 {
		t.Fatalf("%v", h)
	}
	w, _ := EvaluateWork(context.Background(), WorkSpec{EXN: "tp-v2-input0123456789ABCDEF", QDW: 10, XQN: 2}, 1760000000863, in.ID, 1<<24)
	if w.HashInputs[0] != "tp-v2-input0123456789ABCDEF, 1760000000863, "+in.ID || w.Answers[0] != cd.Answers[0] {
		t.Fatalf("seed %q", w.HashInputs[0])
	}
	in.Method = "GET"
	if h, _ = BuildHeaders(context.Background(), in, "hvalue"); h["x-kpsdk-cd"] != "" {
		t.Fatal("GET must not carry cd")
	}
	t.Log(h)
}
