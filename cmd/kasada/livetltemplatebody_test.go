package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveTLTemplateTestPlain(t *testing.T, session string) []byte {
	t.Helper()
	rows := make([]json.RawMessage, 455)
	rows[0], _ = json.Marshal("synthetic-nested-" + session)
	rows[1], _ = json.Marshal("synthetic-root-" + session)
	for i := 2; i < len(rows); i++ {
		rows[i] = json.RawMessage(`[null]`)
	}
	// Preserve property order, Unicode and HTML-sensitive bytes, rather than
	// reserializing fingerprint rows through Go maps or escaped JSON strings.
	rows[2] = json.RawMessage(`{"z":"<>& ","a":1}`)
	rows[3] = json.RawMessage(`["synthetic-` + session + `"]`)
	var plain bytes.Buffer
	plain.WriteByte('[')
	for i, row := range rows {
		if i > 0 {
			plain.WriteByte(',')
		}
		plain.Write(row)
	}
	plain.WriteByte(']')
	return plain.Bytes()
}

func TestLiveTLTemplateRebindPreservesReferenceRows(t *testing.T) {
	reference := liveTLTemplateTestPlain(t, "reference")
	current := liveTLTemplateTestPlain(t, "current")
	built, err := liveTLRebindTemplate(reference, current)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := liveTLTemplateRows(built)
	ref, _ := liveTLTemplateRows(reference)
	own, _ := liveTLTemplateRows(current)
	for i := range got {
		want := ref[i]
		if i < 2 {
			want = own[i]
		}
		if !bytes.Equal(got[i], want) {
			t.Fatalf("row %d was changed unexpectedly", i)
		}
	}
	if !bytes.Equal(reference, liveTLTemplateTestPlain(t, "reference")) || !bytes.Equal(current, liveTLTemplateTestPlain(t, "current")) {
		t.Fatal("mutated an input")
	}
}

func TestLiveTLTemplateRejectsIncompleteInputs(t *testing.T) {
	valid := liveTLTemplateTestPlain(t, "current")
	for _, invalid := range [][]byte{
		[]byte(`null`), []byte(`{}`), []byte(`[]`), []byte(`[`),
		bytes.Replace(valid, []byte(`"synthetic-nested-current"`), []byte(`null`), 1),
		bytes.Replace(valid, []byte(`"synthetic-root-current"`), []byte(`""`), 1),
		bytes.Replace(valid, []byte(`[null]`), []byte(`123`), 1),
	} {
		if _, err := liveTLRebindTemplate(invalid, valid); err == nil {
			t.Fatal("invalid reference accepted")
		}
		if _, err := liveTLRebindTemplate(valid, invalid); err == nil {
			t.Fatal("invalid current plaintext accepted")
		}
	}
}

func TestLiveTLTemplateUsesOnlyCurrentMaterialAndIV(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "vm"), 0700); err != nil {
		t.Fatal(err)
	}
	material, iv := make([]byte, 24), make([]byte, 8)
	for i := range material {
		material[i] = byte(i + 1)
	}
	for i := range iv {
		iv[i] = byte(40 + i)
	}
	current, reference := liveTLTemplateTestPlain(t, "current"), liveTLTemplateTestPlain(t, "reference")
	body, err := vm.BuildTLBody(material, iv, current)
	if err != nil {
		t.Fatal(err)
	}
	stale := append([]byte(nil), material...)
	stale[0]++ // Same identifier, wrong key: must not select it.
	witness, _ := json.Marshal(map[string]any{"tl_key_material": []any{
		map[string]string{"material_hex": hex.EncodeToString(stale)},
		map[string]string{"material_hex": hex.EncodeToString(material)},
		map[string]string{"material_hex": hex.EncodeToString(material)},
		map[string]any{"other_parse_shapes": map[string]int{}},
	}})
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("vm/run904-go.json", witness)
	write("reference.json", reference)
	built, report, err := liveTLApplyTemplate(body, filepath.Join(dir, "reference.json"), dir)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := liveTLRebindTemplate(reference, current)
	gotIV, gotPlain, err := vm.DecryptLivePayload(material[:16], built[10:])
	if err != nil || !bytes.Equal(gotIV, iv) || !bytes.Equal(gotPlain, want) || !bytes.Equal(built[:10], body[:10]) {
		t.Fatal("template framing, session material or plaintext mismatch", err)
	}
	if report["negative_result_conclusive"] != false || report["session_binding_completeness_established"] != false {
		t.Fatal("incomplete session binding was reported as conclusive")
	}
	for _, name := range []string{"tl-template-plaintext.json", "tl-template-body.bin", "tl-template.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("missing/private evidence permissions", name, err)
		}
	}
	for _, badBody := range [][]byte{nil, body[:9], body[:len(body)-1], append([]byte{1, 2}, body[2:]...)} {
		if _, _, _, err := liveTLTemplateMaterial(badBody, witness); err == nil {
			t.Fatal("invalid body accepted")
		}
	}
	wrongWitness, _ := json.Marshal(map[string]any{"tl_key_material": []any{map[string]string{"material_hex": hex.EncodeToString(stale)}}})
	if _, _, _, err := liveTLTemplateMaterial(body, wrongWitness); err == nil {
		t.Fatal("stale material accepted")
	}
}

func TestLiveTLTemplateCannotShareCorruptionControl(t *testing.T) {
	t.Setenv("LIVE_TL_TEMPLATE", "reference.json")
	t.Setenv("LIVE_TL_CORRUPT", "flip")
	if _, err := liveTLTemplateOptions(); err == nil {
		t.Fatal("confounded experiment accepted")
	}
	t.Setenv("LIVE_TL_CORRUPT", "")
	if got, err := liveTLTemplateOptions(); err != nil || got != "reference.json" {
		t.Fatal("template option rejected", err)
	}
}

func TestLiveTLSessionRootsRequireWholeSourceLiteralOperands(t *testing.T) {
	plain := liveTLTemplateTestPlain(t, "current")
	rows, err := liveTLTemplateRows(plain)
	if err != nil {
		t.Fatal(err)
	}
	var roots [2]string
	for i := range roots {
		if err := json.Unmarshal(rows[i], &roots[i]); err != nil {
			t.Fatal(err)
		}
	}
	// The astral prefix occupies two UTF-16 units and four UTF-8 bytes.
	table := "😀" + roots[0] + "|" + roots[1] + "suffix"
	length0, length1 := int64(len(vm.UTF16Units(roots[0]))), int64(len(vm.UTF16Units(roots[1])))
	offset1 := 2 + length0 + 1
	program := vm.Program{StringTable: &table, Ints: []int64{
		22, length0, 2, 22, length1, offset1,
		22, length0, 4, 22, length1, -1, 22, length1, 99999,
		22, length1 + 1, offset1,
	}}
	got, err := liveTLRootLiterals(plain, program, 22)
	if err != nil {
		t.Fatal(err)
	}
	for i, pc := range []int{0, 3} {
		if len(got[i].OperandPCs) != 1 || got[i].OperandPCs[0] != pc {
			t.Fatalf("row %d literal references: %v", i, got[i].OperandPCs)
		}
	}
	for _, p := range []vm.Program{{StringTable: &table}, {Ints: program.Ints}} {
		got, err := liveTLRootLiterals(plain, p, 22)
		if err != nil {
			t.Fatal(err)
		}
		for _, root := range got {
			if len(root.OperandPCs) != 0 {
				t.Fatal("mere string-table/operand presence counted as proof")
			}
		}
	}
	got, err = liveTLRootLiterals(plain, program, 18)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range got {
		if len(root.OperandPCs) != 0 {
			t.Fatal("wrong string tag counted as proof")
		}
	}
}
