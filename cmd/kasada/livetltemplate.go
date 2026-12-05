package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveTLKeyMaterial is the 24-number array the SDK JSON.parses before
// encrypting a /tl body, as captured live on j-1.2.904
// (evidence/2026-10-19/live-chain/hook-run2.json, the `json-array` of length
// 24). key = [0:16], identifier = [16:24].
var liveTLKeyMaterial = []byte{
	197, 126, 132, 108, 177, 4, 85, 131, 99, 228, 44, 66, 194, 162, 6, 6,
	66, 122, 21, 73, 24, 204, 176, 0,
}

// liveTLIdentifier encodes a millisecond clock the way the SDK does: the
// identifier bytes of two independently captured bodies decode as IEEE-754
// big-endian float64 milliseconds that match each capture's own wall time
// (42 7a 15 49 18 cc b0 00 -> 1792420187339, the 2026-10-19 hook run;
// 42 7a 15 83 c9 1c d0 00 -> 1792481726925, the 2026-10-20 real body).
func liveTLIdentifier(epochMillis float64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, math.Float64bits(epochMillis))
	return out
}

// liveTLIdentifierMillis is the inverse, for reading a captured body.
func liveTLIdentifierMillis(id []byte) float64 {
	if len(id) < 8 {
		return 0
	}
	return math.Float64frombits(binary.BigEndian.Uint64(id[:8]))
}

// liveTLKeyConstant answers one question: is the 16-byte cipher key the same
// across sessions? If it is, a /tl body can be built offline from a template
// plaintext, which is how the catmouse "offline-chrome" solver works; if it is
// not, the key is session material and must come from our own run.
//
// The test is a decryption, not an argument: decrypt a body captured in a
// DIFFERENT session with the key captured in this one and see whether the
// plaintext is the JSON row array.
func liveTLKeyConstant(input, out string) error {
	body, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	if len(body) < 11 {
		return fmt.Errorf("body too short: %d bytes", len(body))
	}
	report := map[string]any{
		"body":            input,
		"body_len":        len(body),
		"prefix_hex":      fmt.Sprintf("%x", body[:2]),
		"identifier_hex":  fmt.Sprintf("%x", body[2:10]),
		"identifier_ms":   liveTLIdentifierMillis(body[2:10]),
		"key_hex":         fmt.Sprintf("%x", liveTLKeyMaterial[:16]),
		"key_from":        "evidence/2026-10-19/live-chain/hook-run2.json (different session)",
		"roundtrip_check": fmt.Sprintf("%x", liveTLIdentifier(liveTLIdentifierMillis(body[2:10]))),
	}
	// LIVE_TL_KEY overrides the captured key with a hex one, so a body OUR OWN
	// run produced can be checked against the key that run reported. A body that
	// decrypts to its own JSON row array under its own key is internally
	// consistent: the cipher, the key derivation and the framing all agree.
	material := liveTLKeyMaterial
	if hexKey := os.Getenv("LIVE_TL_KEY"); hexKey != "" {
		raw, hexErr := hex.DecodeString(hexKey)
		if hexErr != nil {
			return hexErr
		}
		if len(raw) != 24 {
			return fmt.Errorf("LIVE_TL_KEY must be 24 bytes of hex (48 chars), got %d", len(raw))
		}
		material = raw
		report["key_hex"] = fmt.Sprintf("%x", material[:16])
		report["key_from"] = "LIVE_TL_KEY (this run's own reported material)"
	}
	iv, plain, derr := vm.DecryptLivePayload(material[:16], body[10:])
	if derr != nil {
		report["decrypt_error"] = derr.Error()
		report["key_constant"] = false
	} else {
		text := string(plain)
		var rows []json.RawMessage
		jerr := json.Unmarshal(plain, &rows)
		report["iv_hex"] = fmt.Sprintf("%x", iv)
		report["plaintext_len"] = len(text)
		report["plaintext_head"] = text[:min(160, len(text))]
		report["plaintext_is_json_array"] = jerr == nil
		report["plaintext_rows"] = len(rows)
		report["key_constant"] = jerr == nil && strings.HasPrefix(text, `["`)
		if jerr != nil {
			report["json_error"] = jerr.Error()
		}
		if err = os.MkdirAll(out, 0700); err != nil {
			return err
		}
		_ = os.WriteFile(filepath.Join(out, "decrypted.json"), plain, 0600)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	fmt.Printf("tl key constant: %v  identifier_ms=%.0f  len=%d\n",
		report["key_constant"], report["identifier_ms"], len(body))
	return writeJSON(filepath.Join(out, "tl-key-constant.json"), report)
}

var _ = base64.StdEncoding

// installLiveTLMaterialWitness wraps the realm's JSON.parse and records every
// parse whose result is a 24-element all-numeric array. That array IS the /tl
// key material: the SDK JSON.parses it immediately before encrypting the body
// (key = [0:16], identifier = [16:24], CLAUDE.md §6.2), and the live capture
// shows exactly that call as its `json-array` of length 24.
//
// This is what makes an offline body testable. The run reaches the key material
// — the last cipher step is 448,256 — even though it never reaches the
// 2,443-block body encryption, so a run that never posts still yields the
// material it would have encrypted with.
//
// It wraps rather than replaces: the original parse is called and its result
// returned unchanged, so the program's own behaviour is untouched.
func installLiveTLMaterialWitness(r *vm.LiveCoreRealm, record func(text string, material []byte)) error {
	return installLiveTLJSONWitness(r, r.JSON, record)
}

func installLiveTLJSONWitness(r *vm.LiveCoreRealm, object vm.LiveOwnPropertyObject, record func(text string, material []byte)) error {
	key := vm.LivePrimitive(vm.String("parse"))
	property, found, err := object.OwnProperty(key)
	if err != nil {
		return err
	}
	if !found || property.Accessor {
		return fmt.Errorf("JSON.parse is not an own data property")
	}
	original := property.Value
	callable, ok := original.Object.(vm.LiveCallable)
	if !ok {
		return fmt.Errorf("JSON.parse is not callable")
	}
	wrapper, err := r.NativeFunction("parse", 2, false, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		result, callErr := callable.Call(this, a)
		if callErr != nil {
			return result, callErr
		}
		text := ""
		if len(a) > 0 && a[0].Object == nil && a[0].Primitive.Kind == vm.KindString {
			text = a[0].Primitive.Str
		}
		if material, okay := liveTLNumericBytes(result, 24); okay {
			record(text, material)
		} else {
			// Every other parse is recorded by SHAPE only (array length, or
			// "non-array"), so a material that arrives in an unexpected form
			// stays visible instead of being silently skipped.
			record("shape:"+liveTLValueShape(result)+" len="+fmt.Sprint(len(text)), nil)
		}
		return result, nil
	})
	if err != nil {
		return err
	}
	if _, err = object.DefineOwnProperty(key, vm.LiveProperty{Value: vm.LiveValue{Object: wrapper},
		Writable: true, Configurable: true}); err != nil {
		return err
	}
	// Control: wrap stringify the same way and count it. If stringify fires and
	// parse does not, the witness works and parse genuinely is never called —
	// without this the two cases look identical and a broken hook would read as
	// a finding.
	skey := vm.LivePrimitive(vm.String("stringify"))
	sProperty, found, err := object.OwnProperty(skey)
	if err != nil {
		return err
	}
	if !found || sProperty.Accessor {
		return fmt.Errorf("JSON.stringify is not an own data property")
	}
	sOriginal := sProperty.Value
	sCallable, ok := sOriginal.Object.(vm.LiveCallable)
	if !ok {
		return fmt.Errorf("JSON.stringify is not callable")
	}
	sWrapper, err := r.NativeFunction("stringify", 3, false, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		result, callErr := sCallable.Call(this, a)
		if callErr == nil && result.Object == nil && result.Primitive.Kind == vm.KindString {
			record(fmt.Sprintf("stringify len=%d", len(result.Primitive.Str)), nil)
			var rows []json.RawMessage
			if json.Unmarshal([]byte(result.Primitive.Str), &rows) == nil && len(rows) == 455 {
				record("plaintext:"+result.Primitive.Str, nil)
			}
		}
		return result, callErr
	})
	if err != nil {
		return err
	}
	_, err = object.DefineOwnProperty(skey, vm.LiveProperty{Value: vm.LiveValue{Object: sWrapper},
		Writable: true, Configurable: true})
	return err
}

// liveTLNumericBytes reports whether a value is an array of exactly want
// numeric elements, and returns them as bytes. Anything else — a different
// length, a hole, a non-number — is not the key material and is refused rather
// than coerced, so a near-miss stays visible instead of becoming a fake key.
func liveTLNumericBytes(v vm.LiveValue, want int) ([]byte, bool) {
	if v.Object == nil {
		return nil, false
	}
	length, err := v.Object.Get(vm.LivePrimitive(vm.String("length")))
	if err != nil || length.Object != nil || length.Primitive.Kind != vm.KindNumber {
		return nil, false
	}
	if int(length.Primitive.Num) != want {
		return nil, false
	}
	out := make([]byte, 0, want)
	for i := 0; i < want; i++ {
		item, e := v.Object.Get(vm.LivePrimitive(vm.String(fmt.Sprint(i))))
		if e != nil || item.Object != nil || item.Primitive.Kind != vm.KindNumber {
			return nil, false
		}
		n := item.Primitive.Num
		if n < 0 || n > 255 || n != math.Trunc(n) {
			return nil, false
		}
		out = append(out, byte(n))
	}
	return out, true
}

// liveTLMaterialReport renders every witnessed 24-byte material for the run
// report: the key, the identifier, and the millisecond clock the identifier
// decodes to, so it can be compared against a captured body's own identifier.
func liveTLMaterialReport(materials [][]byte, texts []string) []map[string]any {
	out := []map[string]any{}
	shapes := map[string]int{}
	for i, m := range materials {
		if m == nil {
			if i < len(texts) {
				shapes[texts[i]]++
			}
			continue
		}
		row := map[string]any{
			"material_hex":   fmt.Sprintf("%x", m),
			"key_hex":        fmt.Sprintf("%x", m[:16]),
			"identifier_hex": fmt.Sprintf("%x", m[16:]),
			"identifier_ms":  liveTLIdentifierMillis(m[16:]),
		}
		if i < len(texts) && texts[i] != "" {
			row["parsed_text"] = texts[i]
		}
		out = append(out, row)
	}
	if len(shapes) > 0 {
		out = append(out, map[string]any{"other_parse_shapes": shapes})
	}
	return out
}

// liveTLValueShape names a parse result's shape for the witness: an array with
// its length, or the kind of thing it is. Used to see what the program parses
// when no 24-number material appears.
func liveTLValueShape(v vm.LiveValue) string {
	if v.Object == nil {
		return "primitive:" + fmt.Sprint(v.Primitive.Kind)
	}
	length, err := v.Object.Get(vm.LivePrimitive(vm.String("length")))
	if err == nil && length.Object == nil && length.Primitive.Kind == vm.KindNumber {
		return fmt.Sprintf("array[%d]", int(length.Primitive.Num))
	}
	return "object"
}

// liveTLDecodeConfig answers the question the key-constant test opened: the
// live capture parses an 84-number CONFIGURATION array immediately before the
// 24-number key material (hook-run2 log events 45 and 46, in that order), so
// the material is the data decoder's output, not a random draw. This runs our
// Go decoder on that captured configuration and compares the result against the
// captured material byte for byte.
//
// If they match, the material is derivable and an offline /tl body is possible.
// If they do not, the decoder needs a session input we have not identified and
// that is stated rather than worked around.
func liveTLDecodeConfig(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var config []float64
	if err = json.Unmarshal(raw, &config); err != nil {
		return err
	}
	units, derr := vm.DecodeLiveData(config)
	report := map[string]any{
		"config_len":      len(config),
		"config_head":     config[:min(8, len(config))],
		"captured_mat":    fmt.Sprintf("%x", liveTLKeyMaterial),
		"captured_source": "hook-run2.json log event 46 (json-array len 24)",
	}
	if derr != nil {
		report["decode_error"] = derr.Error()
		report["material_matches"] = false
	} else {
		text := make([]rune, 0, len(units))
		for _, u := range units {
			text = append(text, rune(u))
		}
		decoded := string(text)
		report["decoded_len"] = len(decoded)
		report["decoded_head"] = decoded[:min(200, len(decoded))]
		var numbers []float64
		jerr := json.Unmarshal([]byte(decoded), &numbers)
		report["decoded_is_json_numbers"] = jerr == nil
		report["decoded_count"] = len(numbers)
		if jerr == nil && len(numbers) == 24 {
			got := make([]byte, 0, 24)
			for _, n := range numbers {
				got = append(got, byte(n))
			}
			report["decoded_material_hex"] = fmt.Sprintf("%x", got)
			report["material_matches"] = fmt.Sprintf("%x", got) == fmt.Sprintf("%x", liveTLKeyMaterial)
		} else {
			report["material_matches"] = false
			if jerr != nil {
				report["json_error"] = jerr.Error()
			}
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	fmt.Printf("tl config decode: material_matches=%v decoded_count=%v\n",
		report["material_matches"], report["decoded_count"])
	return writeJSON(filepath.Join(out, "tl-config-decode.json"), report)
}

// liveTLConfigFraming brute-forces the configuration array's framing against
// the captured material. The 84-number array decodes to an 83-character JSON
// string ("[197,126,...,0]" is 83 chars), so almost every number is one output
// unit and the framing is a prefix of at most a few words. Rather than guess
// which, try each decoder branch against each small prefix length and report
// the combination whose output IS the captured material.
//
// An exhaustive negative is as useful as a hit: it says the 904 material is not
// this decoder's output under any simple framing, which rules the offline path
// out on evidence instead of on a failed first attempt.
func liveTLConfigFraming(input, out string) error {
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var config []float64
	if err = json.Unmarshal(raw, &config); err != nil {
		return err
	}
	want := fmt.Sprintf("%x", liveTLKeyMaterial)
	type attempt struct {
		Branch int    `json:"branch"`
		Skip   int    `json:"skip"`
		Units  int    `json:"units"`
		Head   string `json:"head"`
		Match  bool   `json:"match"`
		Count  int    `json:"json_numbers"`
	}
	tries := []attempt{}
	var hit *attempt
	decoders := map[int]func([]float64) []uint16{
		0: vm.DecodeLiveDataType0,
		1: vm.DecodeLiveDataType1,
		2: vm.DecodeLiveDataType2,
	}
	for branch := 0; branch <= 2; branch++ {
		for skip := 0; skip <= 4 && skip < len(config); skip++ {
			units := decoders[branch](config[skip:])
			runes := make([]rune, 0, len(units))
			for _, u := range units {
				runes = append(runes, rune(u))
			}
			text := string(runes)
			a := attempt{Branch: branch, Skip: skip, Units: len(units),
				Head: text[:min(60, len(text))]}
			var numbers []float64
			if json.Unmarshal([]byte(text), &numbers) == nil {
				a.Count = len(numbers)
				if len(numbers) == 24 {
					got := make([]byte, 0, 24)
					for _, n := range numbers {
						got = append(got, byte(n))
					}
					a.Match = fmt.Sprintf("%x", got) == want
				}
			}
			tries = append(tries, a)
			if a.Match {
				copy := a
				hit = &copy
			}
		}
	}
	report := map[string]any{
		"config_len":  len(config),
		"want_hex":    want,
		"attempts":    tries,
		"match_found": hit != nil,
	}
	if hit != nil {
		report["match"] = hit
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	fmt.Printf("tl config framing: match_found=%v (%d attempts)\n", hit != nil, len(tries))
	for _, a := range tries {
		if a.Count > 0 || a.Match {
			fmt.Printf("  branch=%d skip=%d units=%d json_numbers=%d match=%v\n",
				a.Branch, a.Skip, a.Units, a.Count, a.Match)
		}
	}
	return writeJSON(filepath.Join(out, "tl-config-framing.json"), report)
}

// liveForceParkedPromises is the diagnostic that answers §7b's open question.
//
// The live collector completes — its generator reaches context.stop(), the
// async function resolves with C, and `A.then(send).catch(...)` is registered —
// but C's resolve is written into scope slot 4769 and never read anywhere in
// the run, so A never settles and the send continuation never runs.
//
// Two readings were possible: either our run diverges earlier and the code that
// would resolve C is simply unreached, or C is intentionally a parked
// capability and the send path is elsewhere. Forcing C and watching what the
// program does next separates them in a single run. If the program proceeds to
// encrypt and POST /tl, C was the only gate and every remaining question is
// "what resolves C". If nothing happens, C is not the gate and the send is
// somewhere else.
//
// Only promises that are pending AND have fulfil reactions are forced: those
// are the ones the program is blocked on. A pending promise with no reactions
// is an unused capability and forcing it would prove nothing.
func liveForceParkedPromises(r *vm.LiveCoreRealm, promises []*vm.LivePromise,
	drain func() error) ([]map[string]any, error) {
	forced := []map[string]any{}
	for round := 0; round < 8; round++ {
		target := []*vm.LivePromise{}
		for _, p := range promises {
			if pending, reactions := p.LivePromisePending(); pending && reactions > 0 {
				target = append(target, p)
			}
		}
		if len(target) == 0 {
			break
		}
		for _, p := range target {
			pending, reactions := p.LivePromisePending()
			if !pending {
				continue
			}
			if r.LiveForceFulfil(p, vm.LivePrimitive(vm.Undefined())) {
				forced = append(forced, map[string]any{
					"round": round, "reactions": reactions,
				})
			}
		}
		if err := drain(); err != nil {
			return forced, err
		}
	}
	return forced, nil
}

// liveMathCheck reports what each realm's Math actually holds.
//
// Written because the full-run trace showed every Math method resolving except
// one: `Math.imul` read undefined at step 448,406, and the `undefined.call`
// that followed rejected the promise the send continuation was registered on.
// Math.imul IS installed by vm (livecoremath.go), so the object the
// program reached at that step cannot be the realm Math this check prints — and
// printing both makes which-object-is-it answerable instead of arguable.
func liveMathCheck(r *vm.LiveCoreRealm, cleanWindow vm.LiveValue) map[string]any {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	describe := func(holder vm.LiveValue, label string) map[string]any {
		out := map[string]any{"label": label}
		if holder.Object == nil {
			out["error"] = "holder is not an object"
			return out
		}
		mathValue, err := holder.Object.Get(str("Math"))
		if err != nil {
			out["error"] = err.Error()
			return out
		}
		if mathValue.Object == nil {
			out["math"] = "not an object"
			return out
		}
		owner, ok := mathValue.Object.(vm.LiveOwnPropertyObject)
		if !ok {
			out["math"] = "not an own-property object"
			return out
		}
		names := []string{}
		for _, name := range []string{"imul", "clz32", "pow", "abs", "fround", "hypot", "cbrt", "expm1", "log1p", "log2", "log10", "sinh", "cosh", "tanh", "asinh", "acosh", "atanh", "trunc", "sign", "random"} {
			if _, present, e := owner.OwnProperty(str(name)); e == nil && present {
				names = append(names, name)
			}
		}
		out["present"] = names
		out["has_imul"] = false
		for _, n := range names {
			if n == "imul" {
				out["has_imul"] = true
			}
		}
		return out
	}
	return map[string]any{
		"page":  describe(vm.LiveValue{Object: r.Global}, "page global"),
		"clean": describe(cleanWindow, "second realm window"),
	}
}

// livePromiseRealmReport counts promises per realm and, crucially, lists the
// PENDING ones with reactions per realm — the promises a run is actually
// blocked on, attributed to the realm that created them.
//
// Attribution by prototype identity, not by guesswork: every previous attempt
// to say which realm a stuck promise belonged to was an inference, and several
// were wrong (remaining.md §11.28f, §11.28g).
func livePromiseRealmReport(tags map[*vm.LivePromise]string) map[string]any {
	if len(tags) == 0 {
		return nil
	}
	created := map[string]int{}
	blocked := map[string]int{}
	pending := map[string]int{}
	for p, realm := range tags {
		created[realm]++
		isPending, reactions := p.LivePromisePending()
		if !isPending {
			continue
		}
		pending[realm]++
		if reactions > 0 {
			blocked[realm]++
		}
	}
	return map[string]any{
		"created_by_realm":                created,
		"pending_by_realm":                pending,
		"pending_with_reactions_by_realm": blocked,
		"note":                            "pending WITH reactions is what the run is blocked on; realm by promise prototype identity",
	}
}
