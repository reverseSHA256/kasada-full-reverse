package vm

import (
	"context"
	"reflect"
	"testing"
)

// These are controlled original-code observations, not calculated fixtures.
// The original hash-call arguments were captured at PCs 10021 and 10143.
func TestWorkMatchesOriginal(t *testing.T) {
	for _, c := range []struct {
		spec    WorkSpec
		answers []uint64
		digest  string
	}{
		{WorkSpec{EXN: "tp-v2-input", QDW: 0, XQN: 2}, []uint64{1, 1}, "83fb0f78c67b21f46ca8c9d7a1f49e558ed6de44d01c78ecf4d1faa2dedb3ae2"},
		{WorkSpec{EXN: "tp-v2-input", QDW: 10, XQN: 2}, []uint64{6, 14}, "182c76e6c0682a5e7197476a5b922013e6759353a042f84cead4fe0e1e89f7bc"},
		{WorkSpec{EXN: "test", QDW: 10, XQN: 2, YKJ: "optional", ZSR: "suffix"}, []uint64{4, 5}, "20bca1ce1855efc7efec9ccb5a6052bb8822f8945c9fb2c441a8516e74582ce9"},
	} {
		r, err := EvaluateWork(context.Background(), c.spec, 137, "0123456789abcdef0123456789abcdef", 100)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.Answers, c.answers) || r.Digest != c.digest {
			t.Fatalf("got %+v, want %v %s", r, c.answers, c.digest)
		}
	}
	r, err := EvaluateWork(context.Background(), WorkSpec{EXN: "tp-v2-input", QDW: 10, XQN: 2}, 137, "0123456789abcdef0123456789abcdef", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.HashInputs) != 21 || r.HashInputs[0] != "tp-v2-input, 137, 0123456789abcdef0123456789abcdef" || r.HashInputs[7] != "1, 1629046e0393d54e39261e856842ba3425d8c669a0f55dd73ae3619475702400" {
		t.Fatalf("hash sequence changed: %v", r.HashInputs)
	}
	if _, err = EvaluateWork(context.Background(), WorkSpec{XQN: 2, QDW: 10}, 0, "synthetic", 0); err == nil {
		t.Fatal("missing hash bound")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = EvaluateWork(ctx, WorkSpec{XQN: 2, QDW: 10}, 0, "synthetic", 100); err == nil {
		t.Fatal("cancellation ignored")
	}
}
