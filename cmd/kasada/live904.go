package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// The 904 prelude needs a fixed clock (its decoder buckets Date.now()) and a
// TextEncoder (its bucket checksum hashes UTF-8 bytes). goja supplies neither,
// so both are declared here. Everything else is the ORIGINAL source text.
const live904GojaShims = `
var __at = %d;
Date = (function (R) {
  function D() { if (arguments.length) return new R(arguments[0]); return new R(__at); }
  D.now = function () { return __at; };
  D.prototype = R.prototype; D.parse = R.parse; D.UTC = R.UTC; return D;
})(Date);
function TextEncoder() {}
TextEncoder.prototype.encode = function (s) {
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) { out.push(c); continue; }
    if (c < 0x800) { out.push(0xc0 | c >> 6, 0x80 | c & 63); continue; }
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      var d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        var p = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        out.push(0xf0 | p >> 18, 0x80 | p >> 12 & 63, 0x80 | p >> 6 & 63, 0x80 | p & 63);
        i++; continue;
      }
    }
    out.push(0xe0 | c >> 12, 0x80 | c >> 6 & 63, 0x80 | c & 63);
  }
  return out;
};
var window = { Promise: Promise };
`

// The probe reaches the delayed handler key the way the VM does: a non-numeric,
// non-"undefined" property of the pool Proxy returns function (V) { E = V }.
const live904GojaProbe = `
var __setter = u["\u0000kpset"];
if (typeof __setter !== "function") throw new Error("delayed-key setter absent");
__setter(%d);
var __handlers = [];
for (var __i = 0; __i < %d; __i++) __handlers.push(u[__i].toString());
var __units = [];
for (var __j = 0; __j < P.b.length; __j++) __units.push(P.b.charCodeAt(__j));
console.log(JSON.stringify({
  bucket: Math.round(__at / 18000081) * 12,
  preSpliceLen: c, stringOffset: y, H: H, g: g,
  recordTag: K[0], recordLen: K[1], defaultE: t[Math.floor(c / 2)],
  program: t, tableUnits: __units, handlers: __handlers
}));
`

type live904Report struct {
	Source           string `json:"source"`
	SourceSHA256     string `json:"source_sha256"`
	AtMS             int64  `json:"at_ms"`
	DelayedKey       uint16 `json:"delayed_key"`
	GojaBucket       int64  `json:"goja_bucket"`
	GojaPreSplice    int    `json:"goja_pre_splice_words"`
	GojaOffset       int    `json:"goja_string_offset"`
	GojaRecordTag    int64  `json:"goja_record_tag"`
	GojaDefaultE     int64  `json:"goja_default_delayed_key"`
	GojaProgramWords int    `json:"goja_program_words"`
	GojaTableUnits   int    `json:"goja_table_units"`
	GojaHandlers     int    `json:"goja_handlers"`
	GoProgramWords   int    `json:"go_program_words"`
	GoTableUnits     int    `json:"go_table_units"`
	GoHandlers       int    `json:"go_handlers"`
	ProgramMatch     bool   `json:"program_match_goja"`
	TableMatch       bool   `json:"table_match_goja"`
	HandlersMatch    bool   `json:"handlers_match_goja"`
	FieldsMatch      bool   `json:"scalar_fields_match_goja"`
	NodeOracle       string `json:"node_oracle,omitempty"`
	NodeProgramMatch *bool  `json:"program_match_node,omitempty"`
	NodeTableMatch   *bool  `json:"table_match_node,omitempty"`
	NodeHandlerMatch *bool  `json:"handlers_match_node,omitempty"`
	Notes            string `json:"notes"`
}

type live904GojaOut struct {
	Bucket       int64    `json:"bucket"`
	PreSpliceLen int      `json:"preSpliceLen"`
	StringOffset int      `json:"stringOffset"`
	H            int      `json:"H"`
	G            []int64  `json:"g"`
	RecordTag    int64    `json:"recordTag"`
	RecordLen    int      `json:"recordLen"`
	DefaultE     int64    `json:"defaultE"`
	Program      []int64  `json:"program"`
	TableUnits   []uint16 `json:"tableUnits"`
	Handlers     []string `json:"handlers"`
}

// verifyLive904Profile runs the ORIGINAL 904 decoder prelude in goja, then the
// pure-Go port, and compares every word, string unit and handler source. When a
// Node oracle dump is supplied the Go result is compared against it as well, so
// one report covers both reference engines.
func verifyLive904Profile(input, reference, out, at string, handlerKey uint16) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	when := time.Now()
	if at != "" {
		if when, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	text := string(source)
	head := strings.Index(text, "(function(){")
	end := strings.Index(text, "function G(e){return e.R[")
	if head < 0 || end < 0 || end <= head {
		return fmt.Errorf("904 prelude boundaries not found in %s", input)
	}
	script := fmt.Sprintf(live904GojaShims, when.UnixMilli()) +
		"(function(){" + text[head+len("(function(){"):end] +
		fmt.Sprintf(live904GojaProbe, handlerKey, 186) + "})()"
	raw, err := runGojaReference(script)
	if err != nil {
		return fmt.Errorf("goja original 904 prelude: %w", err)
	}
	var g live904GojaOut
	if err = json.Unmarshal(raw, &g); err != nil {
		return err
	}
	ex, err := vm.ExtractLive904Script(text, when, handlerKey)
	if err != nil {
		return fmt.Errorf("pure-Go 904 extraction: %w", err)
	}
	report := live904Report{
		Source: input, SourceSHA256: digest(source), AtMS: when.UnixMilli(), DelayedKey: handlerKey,
		GojaBucket: g.Bucket, GojaPreSplice: g.PreSpliceLen, GojaOffset: g.StringOffset,
		GojaRecordTag: g.RecordTag, GojaDefaultE: g.DefaultE,
		GojaProgramWords: len(g.Program), GojaTableUnits: len(g.TableUnits), GojaHandlers: len(g.Handlers),
		GoProgramWords: len(ex.Program.Ints), GoTableUnits: len(vm.UTF16Units(*ex.Program.StringTable)),
		GoHandlers: len(ex.Handlers),
		Notes: "goja ran the ORIGINAL prelude text with only a fixed Date and a TextEncoder declared; " +
			"the delayed key was installed through the original pool setter, not patched in.",
	}
	report.FieldsMatch = g.Bucket == ex.Bucket && g.PreSpliceLen == ex.OriginalWords &&
		g.StringOffset == ex.StringOffset && g.RecordTag == 6 && g.H == g.PreSpliceLen+4
	report.ProgramMatch = equalInt64(g.Program, ex.Program.Ints)
	report.TableMatch = vm.UTF16String(g.TableUnits) == *ex.Program.StringTable
	report.HandlersMatch = equalStrings(g.Handlers, ex.Handlers)
	if reference != "" {
		b, err := os.ReadFile(reference)
		if err != nil {
			return err
		}
		var oracle struct {
			Program  []int64         `json:"program"`
			Table    json.RawMessage `json:"table"`
			Handlers []struct {
				Opcode int    `json:"opcode"`
				Source string `json:"source"`
			} `json:"handlers"`
		}
		if err = json.Unmarshal(b, &oracle); err != nil {
			return err
		}
		pm := equalInt64(oracle.Program, ex.Program.Ints)
		table, err := vm.ParseUTF16JSONString(oracle.Table)
		if err != nil {
			return err
		}
		tm := table == *ex.Program.StringTable
		hm := len(oracle.Handlers) == len(ex.Handlers)
		for _, h := range oracle.Handlers {
			if h.Opcode >= len(ex.Handlers) || ex.Handlers[h.Opcode] != h.Source {
				hm = false
				break
			}
		}
		report.NodeOracle, report.NodeProgramMatch, report.NodeTableMatch, report.NodeHandlerMatch = reference, &pm, &tm, &hm
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "live904-profile.json"), report); err != nil {
		return err
	}
	if !report.FieldsMatch || !report.ProgramMatch || !report.TableMatch || !report.HandlersMatch {
		return fmt.Errorf("pure-Go 904 extraction differs from the original goja run (fields %t program %t table %t handlers %t)",
			report.FieldsMatch, report.ProgramMatch, report.TableMatch, report.HandlersMatch)
	}
	if report.NodeProgramMatch != nil && (!*report.NodeProgramMatch || !*report.NodeTableMatch || !*report.NodeHandlerMatch) {
		return fmt.Errorf("pure-Go 904 extraction differs from the Node oracle (program %t table %t handlers %t)",
			*report.NodeProgramMatch, *report.NodeTableMatch, *report.NodeHandlerMatch)
	}
	return nil
}

func equalInt64(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
