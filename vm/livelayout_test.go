package vm

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestLiveLayoutPreservesBindingsLiteralsAndIntrinsics(t *testing.T) {
	source := `function(r){r.r["r"]={r:r};r.apply(r)}`
	got, err := liveLayoutRewrite(source, map[string]string{"r": "R"})
	if err != nil || got != `function(r){r.R["r"]={R:r};r.apply(r)}` {
		t.Fatalf("changed non-record syntax: %s, %v", got, err)
	}
	for _, pair := range [][2]string{
		{`function(n){n.r[1]=n.e}`, `function(n){n.R[1]=n.R}`},
		{`function(n){n.r.apply(n)}`, `function(n){n.R.call(n)}`},
		{`function(n){n.r[1]=n.e}`, `function(other){other.R[1]=other.U}`},
		{`function(n){n.r[1]=n.e}`, `function(n){n.R[2]=n.U}`},
	} {
		a, _ := liveLayoutLexemes(pair[0])
		b, _ := liveLayoutLexemes(pair[1])
		if _, ok := liveLayoutCorrespondence(a, b, nil); ok {
			t.Fatalf("non-layout change accepted: %v", pair)
		}
	}
}

func liveCurrentLayoutFixture(t *testing.T) (*LiveVMLayout, []byte, []string) {
	t.Helper()
	source, err := os.ReadFile("../evidence/2026-10-22/fp-current/baseline/ips.js")
	if os.IsNotExist(err) {
		t.Skip("current source unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../evidence/2026-10-22/fp-current/decoder/extraction.json")
	if err != nil {
		t.Fatal(err)
	}
	var extraction struct{ Handlers []string }
	if err := json.Unmarshal(raw, &extraction); err != nil {
		t.Fatal(err)
	}
	layout, err := DeriveLiveVMLayout(string(source), extraction.Handlers)
	if err != nil {
		t.Fatal(err)
	}
	return layout, source, extraction.Handlers
}

func TestLiveLayoutBindsCurrentPlansAndSourceIdentity(t *testing.T) {
	layout, _, handlers := liveCurrentLayoutFixture(t)
	known := 0
	for _, source := range handlers {
		plan, ok := CompileLiveHandlerWithLayout(source, layout)
		if !ok {
			continue
		}
		known++
		want := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
		if plan.Description().SHA256 != want {
			t.Fatal("bound plan reports the canonical source's hash")
		}
		if plan.closure != nil && !strings.Contains(source, plan.closure.wrapperSource) {
			t.Fatal("created closure would expose source text from another layout")
		}
	}
	if known != len(handlers) {
		t.Fatalf("bound %d plans, want all %d decoded handlers", known, len(handlers))
	}
	if len(layout.Fields()) != 19 {
		t.Fatalf("incomplete helper-bound field layout: %v", layout.Fields())
	}
	for _, mutation := range []string{
		strings.Replace(liveLayoutD, "e.R[0]=r.S", "e.R[0]=r.y", 1),
		strings.Replace(liveLayoutH, "T:null", "T:1", 1),
	} {
		if _, err := DeriveLiveVMLayout(mutation, handlers); err == nil {
			t.Fatal("inconsistent helper scaffold accepted")
		}
	}
}

func TestLiveLatestCapturedLayoutBindsEveryHandler(t *testing.T) {
	source, err := os.ReadFile("../evidence/2026-10-22/fp-live-correct-order-host-11/ips.js")
	if os.IsNotExist(err) {
		t.Skip("latest captured source unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../evidence/2026-10-22/fp-live-correct-order-host-11/opcodes-layout/opcode-map.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Entries []struct {
			Source string `json:"source"`
		} `json:"entries"`
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	handlers := make([]string, len(report.Entries))
	for slot, entry := range report.Entries {
		handlers[slot] = entry.Source
	}
	layout, err := DeriveLiveVMLayout(string(source), handlers)
	if err != nil {
		t.Fatal(err)
	}
	for slot, source := range handlers {
		plan, ok := CompileLiveHandlerWithLayout(source, layout)
		if !ok {
			t.Fatalf("latest handler slot %d has no source-bound plan: %s", slot, source)
		}
		want := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
		if plan.Description().SHA256 != want || len(plan.Description().Operations) == 0 {
			t.Fatalf("latest handler slot %d lost its original source identity", slot)
		}
	}
	if len(handlers) != 189 {
		t.Fatalf("latest handler count = %d, want 189", len(handlers))
	}
}

func TestLiveCurrentDistinctHandlersExecuteTheirSourceBoundOperations(t *testing.T) {
	layout, _, handlers := liveCurrentLayoutFixture(t)
	byFragment := func(fragment string) LiveHandlerPlan {
		t.Helper()
		for _, source := range handlers {
			if strings.Contains(source, fragment) {
				plan, ok := CompileLiveHandlerWithLayout(source, layout)
				if !ok {
					t.Fatalf("current handler %q has no plan", fragment)
				}
				return plan
			}
		}
		t.Fatalf("current handler %q is absent", fragment)
		return LiveHandlerPlan{}
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	h := r.HandlerIO()
	scope := &LiveScope{}
	scopeValue := liveRecord(map[string]LiveValue{"scope": LivePrimitive(Bool(true))})
	h.Scope = func() (*LiveScope, error) { return scope, nil }
	h.Closures = &LiveClosureRuntime{ScopeValue: func(got *LiveScope) LiveValue {
		if got != scope {
			t.Fatal("activeModel captured another scope")
		}
		return scopeValue
	}}

	t.Run("keyinput", func(t *testing.T) {
		object, _ := NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
		_ = object.Set(LivePrimitive(String("keyinput")), LivePrimitive(String("answer")))
		reads := []LiveValue{{Object: object}}
		var stored LiveValue
		h.Read = func(string) (LiveValue, error) { value := reads[0]; reads = reads[1:]; return value, nil }
		h.Store = func(value LiveValue) error { stored = value; return nil }
		if _, err := byFragment(`"keyinput"`).Execute(h, &LiveControlState{}, [4]LiveValue{}); err != nil || stored.Primitive.Str != "answer" {
			t.Fatalf("literal property read = %v, %v", stored, err)
		}
	})

	t.Run("program-splice", func(t *testing.T) {
		program, _ := r.arrayValues([]LiveValue{LivePrimitive(Number(0)), LivePrimitive(Number(1)), LivePrimitive(Number(2)), LivePrimitive(Number(3)), LivePrimitive(Number(4)), LivePrimitive(Number(5))})
		dispatch, _ := r.arrayValues([]LiveValue{LivePrimitive(Number(7)), LivePrimitive(Number(8))})
		state := &LiveControlState{Layout: layout, Frame: &LiveControlFrame{PC: LivePrimitive(Number(4)), Scope: scope}}
		if _, err := byFragment("splice.apply").Execute(h, state, [4]LiveValue{{}, {}, program, dispatch}); err != nil {
			t.Fatal(err)
		}
		if state.Frame.PC.Primitive.Num != 5 {
			t.Fatalf("postincremented pc = %v", state.Frame.PC)
		}
		want := []float64{0, 1, 2, 3, 7, 8, 4, 5}
		for i, expected := range want {
			value, err := program.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
			if err != nil || value.Primitive.Num != expected {
				t.Fatalf("program[%d] = %v, %v; want %v", i, value, err, expected)
			}
		}
	})

	t.Run("activeModel", func(t *testing.T) {
		reads := []LiveValue{LivePrimitive(Number(91)), LivePrimitive(String("payload"))}
		var stored LiveValue
		h.Read = func(string) (LiveValue, error) { value := reads[0]; reads = reads[1:]; return value, nil }
		h.Store = func(value LiveValue) error { stored = value; return nil }
		state := &LiveControlState{Layout: layout, Frame: &LiveControlFrame{PC: LivePrimitive(Number(4)), Scope: scope}}
		if _, err := byFragment(`"activeModel"`).Execute(h, state, [4]LiveValue{}); err != nil {
			t.Fatal(err)
		}
		for key, expected := range map[string]LiveValue{
			"l": LivePrimitive(String("activeModel")), layout.OriginalKey("X"): LivePrimitive(String("payload")), layout.OriginalKey("O"): scopeValue,
		} {
			got, err := stored.Object.Get(LivePrimitive(String(key)))
			if err != nil || !reflect.DeepEqual(got, expected) {
				t.Fatalf("activeModel[%s] = %v, %v; want %v", key, got, err, expected)
			}
		}
	})
}

func TestLiveLayoutPlansMatchOriginalHandlers(t *testing.T) {
	layout, source, _ := liveCurrentLayoutFixture(t)
	count := 0
	for _, category := range []string{"calls", "closures", "control", "effects"} {
		t.Run(category, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("../evidence/2026-10-22/fp-layout/originals", category+".json"))
			if os.IsNotExist(err) {
				t.Skip("current original-handler observations unavailable")
			}
			if err != nil {
				t.Fatal(err)
			}
			var fixture struct {
				SourceSHA256 string            `json:"source_sha256"`
				Sources      map[string]string `json:"original_sources"`
				Sequences    map[string]string `json:"input_sequences"`
				Layout       map[string]string
				Results      []map[string]any
			}
			if err := json.Unmarshal(raw, &fixture); err != nil {
				t.Fatal(err)
			}
			if fixture.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(source)) || !reflect.DeepEqual(fixture.Layout, layout.Fields()) {
				t.Fatal("original fixture belongs to another source/layout")
			}
			for _, want := range fixture.Results {
				count++
				op := int(want["opcode"].(float64))
				original := fixture.Sources[strconv.Itoa(op)]
				plan, ok := CompileLiveHandlerWithLayout(original, layout)
				if !ok {
					t.Fatalf("original handler %d has no bound plan", op)
				}
				var got any
				switch category {
				case "calls":
					got = executeCallFixture(op, want["mode"].(string), *plan.calls, layout)
				case "closures":
					got = executeClosureFixture(op, want["mode"].(string), *plan.closure, layout)
				case "control":
					got = executeControlFixture(op, want["scenario"].(string), *plan.control, layout)
				case "effects":
					got = executeEffectFixture(op, fixture.Sequences[strconv.Itoa(op)], want["mode"].(string), *plan.effects)
				}
				encoded, _ := json.Marshal(got)
				var normalized map[string]any
				_ = json.Unmarshal(encoded, &normalized)
				if !reflect.DeepEqual(normalized, want) {
					expected, _ := json.Marshal(want)
					t.Fatalf("original %d: Go %s\nNode %s", op, encoded, expected)
				}
			}
		})
	}
	t.Logf("%d current original-handler cases checked", count)
}
