package vm

import (
	"os"
	"strings"
	"testing"
)

func TestDeriveLiveDecoderProfileRotatedRegisterField(t *testing.T) {
	raw, err := os.ReadFile("../evidence/2026-10-22/fp-current/baseline/ips.js")
	if os.IsNotExist(err) {
		t.Skip("fresh delivery unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	if strings.Count(source, "K=t.splice(y,t[y+I.r[0]]+2)") != 1 {
		t.Fatal("fresh delivery no longer has the recorded splice")
	}
	profiles, err := DeriveLiveDecoderProfile(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range profiles {
		if !profile.matches(source) {
			t.Fatal("derived profile rejects its own source with rotated register field")
		}
		if profile.matches(strings.Replace(source, "K=t.splice(y,t[y+I.r[0]]+2)", "K=t.splice(y,t[y+I.other[0]]+2)", 1)) {
			t.Fatal("splice field disagrees with the original scope/register helpers")
		}
	}
}

func TestLiveDeriveRegisterFieldRequiresConsistentHelpers(t *testing.T) {
	for _, field := range []string{"R", "r", "stateRegs"} {
		source := "function f(n){return n." + field + "[1]}function p(e){return t[e." + field + "[0]++]>>5}"
		got, err := liveDeriveRegisterField(source)
		if err != nil || got != field {
			t.Fatalf("field %q: got %q, %v", field, got, err)
		}
	}
	for _, source := range []string{
		"function f(n){return n.r[1]}function p(e){return t[e.R[0]++]>>5}",
		"function f(n){return other.r[1]}function p(e){return t[e.r[0]++]>>5}",
		"function f(n){return n.r[1]}function p(e){return t[other.r[0]++]>>5}",
		"function f(n){return n.r[2]}function p(e){return t[e.r[0]++]>>5}",
		"function f(n){return n.r[1]}function p(e){return t[e.r[0]++]>>4}",
	} {
		if _, err := liveDeriveRegisterField(source); err == nil {
			t.Fatalf("inconsistent helper pair accepted: %s", source)
		}
	}
}

// Every delivery's constants must be readable from its own bytes, and the tags
// that were PROBED in that delivery's U reader under Node must be among the
// candidates the derivation enumerates. Membership is the sound assertion: a
// dead duplicate arm can carry the string or double arithmetic on more than one
// g entry, so neither marker is unique and the live one is settled by running
// the program, not by preferring a position.
func TestDeriveLiveDecoderProfileMatchesProbedProfiles(t *testing.T) {
	cases := []struct {
		path    string
		profile LiveDecoderProfile
	}{
		{"../evidence/2026-10-19/src904/ips-904.js", Live904Profile()},
		{"../evidence/2026-10-20/refetch-917/ips-j-1_2_917.js", Live917Profile()},
		{"../evidence/2026-10-21/sso-solve/ips.js", Live917SSOOctober23Profile()},
		{"../evidence/2026-10-21/sso-live-vm/ips-inline.js", Live917SSOOctober21Profile()},
		{"../evidence/2026-10-21/sso-live-vm/reference-profile/ips-inline.js", Live917SSOReferenceProfile()},
	}
	checked := 0
	for _, c := range cases {
		raw, err := os.ReadFile(c.path)
		if os.IsNotExist(err) {
			t.Logf("%s: capture absent on this machine, skipped", c.path)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		derived, err := DeriveLiveDecoderProfile(string(raw))
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if len(derived) == 0 || len(derived) > 96 {
			t.Errorf("%s: %d candidates, want a set small enough to settle by running",
				c.path, len(derived))
			continue
		}
		want := c.profile
		// Every constant that a pattern reads must agree exactly, in every
		// candidate: the candidates differ only in the tag assignment.
		for _, got := range derived {
			if got.GArray != want.GArray || got.BucketFactor != want.BucketFactor ||
				got.ChecksumWords != want.ChecksumWords || got.Checksum != want.Checksum ||
				got.PoolCount != want.PoolCount || got.ConstKey != want.ConstKey ||
				got.Subtract != want.Subtract {
				t.Errorf("%s: derived constants g=%s factor=%d window=%d checksum=%d pool=%d key=%d subtract=%d,"+
					" want g=%s factor=%d window=%d checksum=%d pool=%d key=%d subtract=%d",
					c.path, got.GArray, got.BucketFactor, got.ChecksumWords, got.Checksum,
					got.PoolCount, got.ConstKey, got.Subtract,
					want.GArray, want.BucketFactor, want.ChecksumWords, want.Checksum,
					want.PoolCount, want.ConstKey, want.Subtract)
				break
			}
		}
		found := false
		for _, got := range derived {
			found = found || got.Tags == want.Tags
		}
		if !found {
			t.Errorf("%s: none of the %d candidates carries the probed tags %+v",
				c.path, len(derived), want.Tags)
			continue
		}
		t.Logf("%s: %d candidates, probed tags present", c.path, len(derived))
		checked++
	}
	if checked == 0 {
		t.Skip("no captured ips.js sources on this machine")
	}
}

// A freshly served delivery that no table profile matches must still derive,
// which is the whole point: the table cannot be extended fast enough.
func TestDeriveLiveDecoderProfileReadsAFreshDelivery(t *testing.T) {
	for _, path := range []string{
		"../evidence/2026-10-21/sso-live-sort/ips.js",
		"../evidence/2026-10-21/sso-live-sort2/ips.js",
	} {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			t.Skipf("%s absent on this machine", path)
		}
		if err != nil {
			t.Fatal(err)
		}
		derived, err := DeriveLiveDecoderProfile(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(derived) == 0 {
			t.Fatalf("%s: no candidates", path)
		}
		t.Logf("%s: %d candidates, g=%s factor=%d window=%d checksum=%d pool=%d key=%d",
			path, len(derived), derived[0].GArray, derived[0].BucketFactor,
			derived[0].ChecksumWords, derived[0].Checksum, derived[0].PoolCount,
			derived[0].ConstKey)
	}
}

// 2026-11-17 evening: the served ips.js started picking different local names
// (`var g=[..]` became `var y=[..]`, the reader `var U=function` became
// `var g=function`, the checksum window `s.length` became `E.length`, and the
// register helpers `f`/`p` became `s`/`B`). Derivation must read every
// delivery by shape, not by name. Constants below were read by hand from each
// file; the old dev0 delivery must keep deriving the same way.
func TestDeriveLiveDecoderProfileIgnoresRenamedLocals(t *testing.T) {
	cases := []struct {
		path, gArray, field string
		window              int
		checksum            uint32
	}{
		{"../config/perf-specs/dev0/ips.js", "var g=[42,8,12,30,48,38]", "Q", 11, 2618673399},
		{"../config/perf-specs/rot1117/phone/ips.js", "var y=[6,40,28,50,4,46]", "H", 19, 312668849},
		{"../config/perf-specs/rot1117/edge/ips.js", "var y=[10,44,28,38,8,40]", "", 20, 512881296},
		{"../config/perf-specs/rot1117/mac/ips.js", "var y=[14,12,2,26,16,10]", "", 13, 401083768},
	}
	for _, c := range cases {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			t.Skip("saved delivery unavailable: ", c.path)
		}
		source := string(raw)
		derived, err := DeriveLiveDecoderProfile(source)
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		for _, got := range derived {
			if got.GArray != c.gArray || got.ChecksumWords != c.window || got.Checksum != c.checksum ||
				(c.field != "" && got.RegisterField != c.field) {
				t.Errorf("%s: g=%s window=%d checksum=%d field=%s, want g=%s window=%d checksum=%d field=%s",
					c.path, got.GArray, got.ChecksumWords, got.Checksum, got.RegisterField,
					c.gArray, c.window, c.checksum, c.field)
				break
			}
			if !got.matches(source) {
				t.Errorf("%s: derived profile rejects its own source", c.path)
				break
			}
		}
		if _, ok := LiveEvaluatedProfile(source, derived); !ok {
			t.Errorf("%s: reader arms do not evaluate to one of %d candidates", c.path, len(derived))
		}
	}
}

// The const key binding was `var C=a?E:<sum>;` until 2026-12-04, when a
// delivery served `var u=c?E:<sum>;`: every local in it is renamed per serve.
func TestLiveDeriveConstKeyIgnoresRenamedBinding(t *testing.T) {
	for _, src := range []string{
		"x;var C=a?E:-69-17+53+21+18+55-55+49;y",
		"x;var u=c?E:-69-17+53+21+18+55-55+49;y",
		"x;var $q=_b?E1:-69-17+53+21+18+55-55+49;y",
	} {
		m := liveDeriveConstKey.FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("%q: no const key", src)
		}
		got, err := liveFoldSignedSum(m[1])
		if err != nil || got != 55 {
			t.Fatalf("%q: got %d, %v; want 55", src, got, err)
		}
	}
}

func TestDeriveLiveDecoderProfileReads1204Delivery(t *testing.T) {
	raw, err := os.ReadFile("../config/perf-specs/live1204/ips.js")
	if err != nil {
		t.Skip("saved delivery unavailable: config/perf-specs/live1204")
	}
	source := string(raw)
	derived, err := DeriveLiveDecoderProfile(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range derived {
		if got.ConstKey != 65 || got.GArray != "var g=[34,16,24,18,30,8]" || got.ChecksumWords != 14 || got.Checksum != 531386820 {
			t.Fatalf("got key=%d g=%s window=%d checksum=%d", got.ConstKey, got.GArray, got.ChecksumWords, got.Checksum)
		}
		if !got.matches(source) {
			t.Fatal("derived profile rejects its own source")
		}
	}
	if _, ok := LiveEvaluatedProfile(source, derived); !ok {
		t.Fatalf("reader arms do not evaluate to one of %d candidates", len(derived))
	}
}

// The 2026-12-04 delivery binds the handler pool to `C=new Proxy(` (was `u=`).
func TestLive1204DeliveryHandlerKey(t *testing.T) {
	raw, err := os.ReadFile("../config/perf-specs/live1204/ips.js")
	if err != nil {
		t.Skip("saved delivery unavailable: config/perf-specs/live1204")
	}
	source := string(raw)
	derived, err := DeriveLiveDecoderProfile(source)
	if err != nil {
		t.Fatal(err)
	}
	profile, ok := LiveEvaluatedProfile(source, derived)
	if !ok {
		t.Fatal("no evaluated profile")
	}
	keys, err := BruteForceLiveDelayedKey(source, profile)
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
}

// The pool alphabet local (`T` in every delivery so far) is bound by name from
// the pool decode call `<f>(<x>,<alphabet>,<base>).map`, never pinned.
func TestLiveProfilePoolAlphaBaseFollowsRenamedAlphabet(t *testing.T) {
	for _, name := range []string{"T", "Zq", "$a"} {
		tail := `C=new Proxy("x".split("|"),{});var R="length";var ` + name + `="abcXYZ";var E=1;S(o,` + name + `,46).map(f)`
		alphabet, base := liveProfilePoolAlphaBase(tail)
		if alphabet == nil || base == nil || alphabet[1] != "abcXYZ" || base[1] != "46" {
			t.Fatalf("%s: alphabet=%v base=%v", name, alphabet, base)
		}
	}
}
