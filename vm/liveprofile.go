package vm

// The live build rotates. On 2026-10-20 the host replaced j-1.2.904 with
// j-1.2.917 inside a single session, so a decoder hard-wired to one build's
// constants stops working without warning.
//
// Reading both sources through the same anchored patterns
// (evidence/2026-10-20/refetch-917/profile-markers.json) established that 917
// keeps the 904 MECHANISM exactly — time-bucketed words with a per-word prefix
// -sum subtraction, an FNV-1a-shaped checksum over a prefix of the decoded
// words, a spliced string record, and a radix-coded encrypted handler pool with
// a constant key and a run-time delayed key — and moves only constants:
//
//	                     904                      917
//	g                    [38,40,20,44,6,22]       [6,48,40,46,44,4]
//	checksum             19 words / 3307601149    21 words / 322100964
//	FNV basis, prime     2166136261, 16777619     unchanged
//	bucket factor a      12                       3
//	alphabet base        47                       39
//	pool base/mod/count  49 / 25 / 186            45 / 21 / 185
//	constant key C       72                       13
//	unit transform       &4294967232 | *41&63     unchanged
//	record offset        [c+L.indexOf(".")]^H     unchanged
//	splice               K=t.splice(y,t[y+I.R[0]]+2)  unchanged
//
// So the decoder is parameterised here rather than copied per build. Each
// profile keeps its own constant gate, so an unseen build is refused by every
// profile instead of being mis-decoded by one. No JavaScript is evaluated.
import (
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja/parser"
)

// LiveDecoderProfile is one build's constants. The alphabet, its base and the
// pool's alphabet/base/mod are read from the source by the shared patterns, so
// they are not repeated here: only values that cannot be recovered by pattern,
// or that gate the profile, live in this struct.
type LiveDecoderProfile struct {
	Build string
	// Tags are the operand tag meanings, probed per build in the ORIGINAL U
	// reader. The positional order of g changes between builds, so these are
	// observed, never inferred from g's layout.
	Tags LiveOperandTags
	// GArray is the exact `var g=[…]` text, which is also the profile gate.
	GArray string
	// BucketFactor multiplies Math.round(now/18000081); the decoder tries the
	// centre bucket and one step either side.
	BucketFactor int64
	// ChecksumWords is how many decoded words the bucket checksum covers, and
	// Checksum is the value it must equal.
	ChecksumWords int
	Checksum      uint32
	// PoolCount is the number of encrypted handlers; the pool holds one more
	// item, the shared function prefix.
	PoolCount int
	// ConstKey is the non-delayed handler key (the source writes it as an
	// obfuscated sum; the evaluated value is what matters).
	ConstKey uint16
	// Subtract selects the per-word subtraction table. 904 subtracts a PREFIX
	// SUM of the bucket's digits through an inner Proxy; 917 dropped the Proxy
	// and subtracts the plain digit. Indexing is the same in both (one step per
	// decoded word), so only the table differs — and getting it wrong makes
	// every bucket fail the checksum rather than decode visibly wrong.
	Subtract liveSubtractMode
	// SubtractShape is the exact source text of that helper, so a build which
	// changes the scheme again is refused instead of silently mis-decoded. The
	// helper's parameter name is randomized per delivery, so a derived profile
	// stores the text this delivery actually carries.
	SubtractShape string
	// FactorName is the identifier the delivery binds the bucket factor to.
	// Every capture up to 2026-10-21 used "a", which the gate assumed; a live
	// fetch that renamed it was then refused by a profile whose constants were
	// all correct. Empty means "a".
	FactorName string
	// RegisterField is read from the scope and raw-word helpers. Empty keeps
	// the original R spelling for historical table profiles. The splice must
	// use this same field; it is not accepted as an arbitrary wildcard.
	RegisterField string
}

// factorName is the delivery's bucket-factor identifier, defaulting to the
// name every captured artifact used before the name was observed to rotate.
func (p LiveDecoderProfile) factorName() string {
	if p.FactorName == "" {
		return "a"
	}
	return p.FactorName
}

// liveSubtractMode is the per-word subtraction scheme.
type liveSubtractMode int

const (
	// liveSubtractPrefixSum is 904: entry k is the sum of the first k digits.
	liveSubtractPrefixSum liveSubtractMode = iota
	// liveSubtractDigit is 917 (and 522): entry k is digit k itself.
	liveSubtractDigit
	// The 2026-10-21 artifact starts its digit index at the sum of the digits.
	liveSubtractDigitSumStart
)

// Live904OperandTags and Live917OperandTags are probed, not derived.
// 904 (u-tags-node.json):  38 null, 40 double, 20 false, 44 undefined, 6 string, 22 true.
// 917 (u-tags-917.json):   4 null, 6 double, 40 string, 44 false, 46 true, 48 undefined.
func Live917OperandTags() LiveOperandTags {
	return LiveOperandTags{String: 40, Double: 6, True: 46, False: 44, Null: 4, Undefined: 48}
}

// Live904Profile is build j-1.2.904, the build the differential gate is built on.
func Live904Profile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.904", Tags: Live904OperandTags(), GArray: "var g=[38,40,20,44,6,22]",
		BucketFactor: 12, ChecksumWords: 19, Checksum: 3307601149, PoolCount: 186, ConstKey: 72,
		Subtract:      liveSubtractPrefixSum,
		SubtractShape: "new Proxy(Array.from(u.toString(),Number)",
	}
}

// Live917Profile is build j-1.2.917, served live on 2026-10-20.
func Live917Profile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", Tags: Live917OperandTags(), GArray: "var g=[6,48,40,46,44,4]",
		BucketFactor: 3, ChecksumWords: 21, Checksum: 322100964, PoolCount: 185, ConstKey: 13,
		Subtract: liveSubtractDigit,
		SubtractShape: "var r=Array.from(u.toString(),Number),e=r.length,n=0;" +
			"return function(t){return t-r[n++%e]}",
	}
}

// liveKnownProfiles is the full set, in the order detection tries them.
func liveKnownProfiles() []LiveDecoderProfile {
	return []LiveDecoderProfile{Live904Profile(), Live917Profile(), Live917October21Profile(),
		Live917SSOOctober21Profile(), Live917SSOReferenceProfile(), Live917SSOOctober23Profile(),
		Live917SSOOctober21SortProfile()}
}

// Live917SSOOctober23Profile is the decoder served live from
// sso.secureserver.net on 2026-10-21 (the run in remaining.md §11.24). The
// /fp URL labels it j-1.2.917, but every per-build constant differs from the
// four earlier 917 captures, so Kasada re-randomized the decoder under one
// version label again. Constants localised with live-profile-markers; operand
// tags PROBED from the served U reader (evidence/2026-10-21/newprofile/
// probe-tags.js), not read by position, because g's positional meaning rotates
// between deliveries (here the string tag is g[0]=16; in 904 it was g[4]=6).
func Live917SSOOctober23Profile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", GArray: "var g=[16,6,2,46,28,4]",
		Tags:         LiveOperandTags{String: 16, Double: 6, True: 2, False: 4, Null: 28, Undefined: 46},
		BucketFactor: 6, ChecksumWords: 11, Checksum: 531148884, PoolCount: 186, ConstKey: 33,
		Subtract:      liveSubtractDigit,
		SubtractShape: "var r=Array.from(u.toString(),Number),e=r.length,n=0;return function(t){return t-r[n++%e]}",
	}
}

// Live917SSOOctober21SortProfile is the SEVENTH distinct decoder served under
// the j-1.2.917 label, fetched live from sso.secureserver.net on 2026-10-21
// after the Array.prototype.sort gap was closed; the previous profile stopped
// matching mid-session, which is the rotation this struct exists for.
// Constants localised with -mode live-profile-markers
// (evidence/2026-10-21/profile-sort/profile-markers.json). The constant key is
// the source's own obfuscated sum -86+53+44+49+51+30-56+7+26-51 = 67, and the
// FNV prime is written as 29074030-16422741+13741101-12104573-1393634+3883436
// = 16777619, unchanged.
//
// Operand tags are PROBED in the served U reader
// (evidence/2026-10-21/profile-sort/probe-tags.js), never read from g's
// positions: here the string tag is g[3]=2, where the previous delivery put it
// at g[0]=16 and 904 at g[4]=6.
//
// The subtraction is back to 904's prefix-sum Proxy: the helper reads
// `a.slice(0,o).reduce(...)` behind a `b` counter getter, so entry k is the sum
// of the first k digits, not digit k.
func Live917SSOOctober21SortProfile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", GArray: "var g=[36,42,46,2,30,40]",
		Tags:         LiveOperandTags{String: 2, Double: 42, True: 30, False: 40, Null: 36, Undefined: 46},
		BucketFactor: 12, ChecksumWords: 19, Checksum: 4275518776, PoolCount: 180, ConstKey: 67,
		Subtract:      liveSubtractPrefixSum,
		SubtractShape: "new Proxy(Array.from(u.toString(),Number)",
	}
}

// Live917SSOReferenceProfile describes the previously captured SSO reference.
// It is used for offline Go comparisons with that artifact's recorded rows.
func Live917SSOReferenceProfile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", GArray: "var g=[10,6,40,38,28,42]",
		Tags:         LiveOperandTags{String: 10, Double: 6, True: 28, False: 42, Null: 40, Undefined: 38},
		BucketFactor: 4, ChecksumWords: 11, Checksum: 3636940320, PoolCount: 180, ConstKey: 19,
		Subtract:      liveSubtractDigit,
		SubtractShape: "var r=Array.from(u.toString(),Number),e=r.length,n=0;return function(t){return t-r[n++%e]}",
	}
}

// Live917SSOOctober21Profile is the inline SSO artifact measured in real
// Chrome 155 on 2026-10-21. Its subtraction helper is the original prefix sum.
func Live917SSOOctober21Profile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", GArray: "var g=[48,38,28,40,36,4]",
		Tags:         LiveOperandTags{String: 28, Double: 40, True: 4, False: 36, Null: 38, Undefined: 48},
		BucketFactor: 16, ChecksumWords: 19, Checksum: 55531812, PoolCount: 181, ConstKey: 95,
		Subtract: liveSubtractPrefixSum, SubtractShape: "new Proxy(Array.from(u.toString(),Number)",
	}
}

// Live917October21Profile is the independently probed 654149-byte artifact
// fetched on 2026-10-21. The version label alone does not identify a decoder.
// Its U reader was measured in real Chrome 155 (webdriver:false).
func Live917October21Profile() LiveDecoderProfile {
	return LiveDecoderProfile{
		Build: "j-1.2.917", GArray: "var g=[18,20,30,14,28,22]",
		Tags:         LiveOperandTags{String: 28, Double: 20, True: 18, False: 14, Null: 30, Undefined: 22},
		BucketFactor: 7, ChecksumWords: 15, Checksum: 3036286036, PoolCount: 190, ConstKey: 38,
		Subtract: liveSubtractDigitSumStart,
		SubtractShape: "var r=Array.from(u.toString(),Number),e=r.length,n=r.reduce(function(t,a){return t+a},0);" +
			"return function(t){return t-r[n++%e]}",
	}
}

// Shared source patterns. The decoder shape is identical across builds, so the
// same expressions locate every per-build value that can be read off the text.
var (
	// Name-agnostic since the 2026-11-17 rotation (§11.115): the minifier now
	// renames locals per serve, so the encoded stream is `var <any>="..."` (was
	// `var F=`) and is told apart by being the one string literal longer than
	// liveEncodedMinLen; the decode call is `var t=<fn>(<enc>,"alphabet",base)`
	// (was `var t=A(F,..)`) — only the output name `t` is stable.
	liveProfileEncoded  = regexp.MustCompile(`var [A-Za-z0-9_$]+="([^"\r\n]{101,})"`)
	liveProfileAlphabet = regexp.MustCompile(`var t=[A-Za-z0-9_$]+\([A-Za-z0-9_$]+,"([^"\r\n]+)",(\d+)\)`)
	liveProfileProxy    = regexp.MustCompile(`[A-Za-z_$][\w$]*=new Proxy\(("[^"\r\n]+")\.split\("([^"\r\n]+)"\),`)
	// Name-agnostic since the 2026-11-17 rotation (§11.115): the pool decode
	// call was `d(_,T,N).map`, now e.g. `S(o,T,N).map`, and the item xor was
	// `S^C+R%N`, now e.g. `d^C+c%N`. The alphabet local (`T` so far) is bound
	// from the call by liveProfilePoolAlphaBase, not pinned (2026-12-04).
	liveProfilePoolBase  = regexp.MustCompile(`[A-Za-z0-9_$]+\([A-Za-z0-9_$]+,([A-Za-z_$][\w$]*),(\d+)\)\.map`)
	liveProfilePoolMod   = regexp.MustCompile(`String\.fromCharCode\([A-Za-z0-9_$]+\^[A-Za-z0-9_$]+\+[A-Za-z0-9_$]+%(\d+)\)`)
	liveProfilePoolCount = regexp.MustCompile(`Array\.from\(\{length:(\d+)\}`)
	// Name-agnostic since the 2026-11-17 rotation (§11.115): the record-offset
	// read was `[c+L.indexOf(".")]^H`, now e.g. `[f+L.indexOf(".")]^p`; only `L`
	// is stable.
	liveProfileRecordOff = regexp.MustCompile(`\[[A-Za-z0-9_$]+\+L\.indexOf\("\."\)\]\^[A-Za-z0-9_$]+`)
	liveProfileUnitXform = regexp.MustCompile(`&4294967232`)
)

const (
	// liveEncodedMinLen: the encoded program is ~300 KB; every other
	// `var x="..."` literal in a delivery is under 90 units.
	liveEncodedMinLen = 100
	// Literal anchors: the gate finds these with a substring scan and runs the
	// name-agnostic regexp only on the few bytes around each hit.
	liveProfileRecordOffAnchor = `+L.indexOf(".")]^`
	liveProfileSpliceAnchor    = `=t.splice(`
	liveProfileUnitXformText   = `&4294967232`
)

// liveProfileSplice is the string-record splice for one register field.
// Name-agnostic since the 2026-11-17 rotation (§11.115): it was
// `K=t.splice(y,t[y+I.R[0]]+2)`, now e.g. `X=t.splice(m,t[m+A.H[0]]+2)`; only
// `t` and the register field are stable.
func liveProfileSplice(field string) *regexp.Regexp {
	const id = `[A-Za-z0-9_$]+`
	return regexp.MustCompile(id + `=t\.splice\(` + id + `,t\[` + id + `\+` + id + `\.` +
		regexp.QuoteMeta(field) + `\[0\]\]\+2\)`)
}

// liveShapeNear reports whether re matches around some occurrence of the
// literal anchor, which avoids running the regexp over the whole ~330 KB source.
func liveShapeNear(source, anchor string, re *regexp.Regexp) bool {
	const pad = 96
	for from := 0; ; {
		i := strings.Index(source[from:], anchor)
		if i < 0 {
			return false
		}
		at := from + i
		lo, hi := max(at-pad, 0), min(at+len(anchor)+pad, len(source))
		if re.MatchString(source[lo:hi]) {
			return true
		}
		from = at + 1
	}
}

// matches reports whether a source carries every shape this profile requires.
// The gate is deliberately strict: a build that moved a constant we do not know
// about must fail here rather than decode into plausible nonsense.
func (p LiveDecoderProfile) matches(source string) bool {
	key := liveMatchKey{gate: p.gateKey(), source: source}
	liveMatchMu.Lock()
	for _, e := range liveMatchMemo {
		if e.key == key {
			liveMatchMu.Unlock()
			return e.ok
		}
	}
	liveMatchMu.Unlock()
	ok := p.matchesUncached(source)
	liveMatchMu.Lock()
	liveMatchMemo = append(liveMatchMemo, liveMatchEntry{key, ok})
	if len(liveMatchMemo) > 16 {
		liveMatchMemo = liveMatchMemo[1:]
	}
	liveMatchMu.Unlock()
	return ok
}

// gateKey names every profile field the gate and the pool decode read.
// liveFindEncoded is liveProfileEncoded.FindStringSubmatch without the regexp
// machine, which spent ~17 ms capturing the ~300 KB group. Same rule: the
// leftmost `var <identifier>="` followed by more than liveEncodedMinLen units
// other than `"`, CR, LF, then `"`. Name-agnostic since the 2026-11-17
// rotation (§11.115; it was `var F="`). TestLiveFindEncodedMatchesRegexp pins it.
func liveFindEncoded(source string) []string {
	const open = "var "
	for from := 0; ; {
		i := strings.Index(source[from:], open)
		if i < 0 {
			return nil
		}
		at := from + i
		name := at + len(open)
		for name < len(source) && liveIdentByte(source[name]) {
			name++
		}
		if name > at+len(open) && strings.HasPrefix(source[name:], `="`) {
			start := name + 2
			end := strings.IndexAny(source[start:], "\"\r\n")
			if end > liveEncodedMinLen && source[start+end] == '"' {
				return []string{source[at : start+end+1], source[start : start+end]}
			}
		}
		from = at + 1
	}
}

func liveIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (p LiveDecoderProfile) gateKey() string {
	return fmt.Sprintf("%#v", p)
}

// The gate scans a ~330 KB source with five regexps and runs several times per
// solve on the same source; remember the last few answers.
type liveMatchKey struct{ gate, source string }
type liveMatchEntry struct {
	key liveMatchKey
	ok  bool
}

var (
	liveMatchMu   sync.Mutex
	liveMatchMemo []liveMatchEntry
)

func (p LiveDecoderProfile) matchesUncached(source string) bool {
	if !strings.Contains(source, p.GArray) ||
		!strings.Contains(source, fmt.Sprintf("f=%d", p.Checksum)) ||
		// Name-agnostic since the 2026-11-17 rotation (§11.115): the window is
		// the loop guard `&&<any>.length===N){for` (was `s.length===N`), and the
		// bucket array is assigned to a renamed local (was `i=[Math.round..`).
		!strings.Contains(source, fmt.Sprintf(".length===%d){for", p.ChecksumWords)) ||
		!strings.Contains(source, fmt.Sprintf("[Math.round(+new Date/18000081)*%s]", p.factorName())) ||
		!strings.Contains(source, fmt.Sprintf(",%s=%d,", p.factorName(), p.BucketFactor)) ||
		!strings.Contains(source, p.SubtractShape) {
		return false
	}
	splice := "R"
	if p.RegisterField != "" {
		field, err := liveDeriveRegisterField(source)
		if err != nil || field != p.RegisterField {
			return false
		}
		splice = field
	}
	// The shared mechanism must be present too, or the constants mean nothing.
	// Since the 2026-11-17 rotation (§11.115) the record-offset and splice
	// shapes are name-agnostic regexps, run only around their literal anchors;
	// TestLiveProfileLiteralShapes pins them against the old and rotated text.
	return liveFindEncoded(source) != nil && liveProfileAlphabet.MatchString(source) &&
		liveShapeNear(source, liveProfileRecordOffAnchor, liveProfileRecordOff) &&
		liveShapeNear(source, liveProfileSpliceAnchor, liveProfileSplice(splice)) &&
		strings.Contains(source, liveProfileUnitXformText)
}

// DetectLiveDecoderProfile picks the build from the source itself, so callers
// need not know which build the host is currently serving. An unseen build is
// an error, never a guess.
func DetectLiveDecoderProfile(source string) (LiveDecoderProfile, error) {
	for _, p := range liveKnownProfiles() {
		if p.matches(source) {
			return p, nil
		}
	}
	return LiveDecoderProfile{}, fmt.Errorf("unrecognised live ips.js decoder profile: " +
		"no known build's constants match this source")
}

// liveProfileChecksum is the FNV-1a-shaped bucket checksum: int32 xor against
// each UTF-8 byte of the comma-joined decoded words, binary64 product with
// 16777619, read back as uint32. Both observed builds use the standard basis
// and prime; only the window and expected value differ.
func liveProfileChecksum(words []int64) uint32 { return liveChecksum(words) }

// liveProfileSubtractTable builds the per-word subtraction table for a bucket.
// Array.from(String(bucket), Number) yields NaN for a sign character, which the
// original would propagate as NaN words rather than decode, so a negative
// bucket is refused instead of imitated.
func liveProfileSubtractTable(bucket int64, mode liveSubtractMode) ([]int64, error) {
	if mode == liveSubtractPrefixSum {
		return live904DigitPrefixSums(bucket)
	}
	text := strconv.FormatInt(bucket, 10)
	if strings.HasPrefix(text, "-") {
		return nil, fmt.Errorf("unsupported pre-epoch bucket %d", bucket)
	}
	digits := make([]int64, len(text))
	for i := 0; i < len(text); i++ {
		digits[i] = int64(text[i] - '0')
	}
	if mode == liveSubtractDigitSumStart {
		start := int64(0)
		for _, digit := range digits {
			start += digit
		}
		rotated := make([]int64, len(digits))
		for i := range rotated {
			rotated[i] = digits[(i+int(start))%len(digits)]
		}
		return rotated, nil
	}
	return digits, nil
}

// decodeLiveProfileWords is the original inner decoder for one candidate
// bucket. It returns nil with no error when the checksum rejects the bucket,
// exactly as the original returns undefined and the caller tries the next one.
func decodeLiveProfileWords(encoded, alphabet string, base int, bucket int64,
	p LiveDecoderProfile) ([]int64, error) {
	chars := UTF16Units(alphabet)
	radix := len(chars) - base
	if base < 1 || radix <= 1 {
		return nil, fmt.Errorf("invalid alphabet/base")
	}
	digits := map[uint16]int{}
	for i, ch := range chars {
		if _, ok := digits[ch]; ok {
			return nil, fmt.Errorf("duplicate alphabet unit")
		}
		digits[ch] = i
	}
	sums, err := liveProfileSubtractTable(bucket, p.Subtract)
	if err != nil {
		return nil, err
	}
	input := UTF16Units(encoded)
	words := make([]int64, 0, len(input))
	checked := false
	for pos := 0; pos < len(input); {
		// The original tests the checksum at the top of the outer loop, so it
		// only runs while a further word is still pending.
		if !checked && len(words) == p.ChecksumWords {
			checked = true
			if liveProfileChecksum(words[:p.ChecksumWords]) != p.Checksum {
				return nil, nil
			}
		}
		value, factor := float64(0), float64(1)
		for consumed := 0; ; consumed++ {
			if pos >= len(input) || consumed > 64 {
				return nil, fmt.Errorf("truncated/oversized encoded word")
			}
			// The original uses `map.get(unit)||0`, so an unlisted unit decodes
			// as digit 0 instead of failing.
			digit := digits[input[pos]]
			pos++
			d := digit
			if digit >= base {
				d = digit%base + base
			}
			value += factor * float64(d)
			if math.IsInf(value, 0) || value > 1<<53 {
				return nil, fmt.Errorf("word exceeds exact integer range")
			}
			if digit < base {
				words = append(words, int64(toInt32(value))-sums[len(words)%len(sums)])
				break
			}
			factor *= float64(radix)
		}
	}
	if !checked {
		return nil, fmt.Errorf("stream shorter than the checksum prefix")
	}
	return words, nil
}

// DecodeLiveProfileProgram decodes the program words and splices out the
// string record for one build, without touching the handler pool. It is the
// half of extraction that needs no delayed key, so a new build can be decoded
// and inspected before its key is known.
func DecodeLiveProfileProgram(source string, at time.Time, p LiveDecoderProfile) (*LiveExtraction, error) {
	if !p.matches(source) {
		return nil, fmt.Errorf("source does not match the %s decoder profile", p.Build)
	}
	enc := liveFindEncoded(source)
	alpha := liveProfileAlphabet.FindStringSubmatch(source)
	if enc == nil || alpha == nil {
		return nil, fmt.Errorf("%s encoded stream or alphabet not found", p.Build)
	}
	base, err := strconv.Atoi(alpha[2])
	if err != nil {
		return nil, err
	}
	centre := int64(math.Floor(float64(at.UnixMilli())/18000081+0.5)) * p.BucketFactor
	var words []int64
	var bucket int64
	for _, candidate := range []int64{centre, centre - p.BucketFactor, centre + p.BucketFactor} {
		decoded, decodeErr := decodeLiveProfileWords(enc[1], alpha[1], base, candidate, p)
		if decodeErr != nil {
			return nil, decodeErr
		}
		if decoded != nil {
			words, bucket = decoded, candidate
			break
		}
	}
	if words == nil {
		return nil, fmt.Errorf("%s time-bucket checksum failed for the current and adjacent buckets", p.Build)
	}
	// y = t[c + L.indexOf(".")] ^ H, where L is 28 random lowercase letters so
	// indexOf(".") is -1, and H = c + ("" + true).length.
	count := len(words)
	offset := int(int32(words[count-1]) ^ int32(count+4))
	if offset < 0 || offset+1 >= count {
		return nil, fmt.Errorf("invalid %s string record offset %d", p.Build, offset)
	}
	if words[offset] != p.Tags.String {
		return nil, fmt.Errorf("%s string record tag %d, want %d", p.Build, words[offset], p.Tags.String)
	}
	length := int(words[offset+1])
	end := offset + length + 2
	if length < 0 || end > count {
		return nil, fmt.Errorf("invalid %s string record length %d", p.Build, length)
	}
	units := make([]uint16, length)
	for i, w := range words[offset+2 : end] {
		units[i] = uint16(uint32(w)&0xffffffc0 | uint32(w)*41&63)
	}
	table := UTF16String(units)
	program := append(append([]int64{}, words[:offset]...), words[end:]...)
	return &LiveExtraction{
		SourceSHA256:  fmt.Sprintf("%x", sha256.Sum256([]byte(source))),
		Program:       Program{Ints: program, StringTable: &table},
		OriginalWords: count,
		StringOffset:  offset,
		Bucket:        bucket,
	}, nil
}

// extractLiveProfileHandlers decodes the encrypted handler pool for one build.
func extractLiveProfileHandlers(source string, delayedKey uint16,
	p LiveDecoderProfile) ([]string, error) {
	// The key search parses the winning key's 185 handlers, then extraction
	// asks for the same set again; reuse the last successful answer.
	key := liveHandlersKey{match: liveMatchKey{gate: p.gateKey(), source: source}, delayed: delayedKey}
	liveMatchMu.Lock()
	if liveHandlersMemo.handlers != nil && liveHandlersMemo.key == key {
		handlers := append([]string(nil), liveHandlersMemo.handlers...)
		liveMatchMu.Unlock()
		return handlers, nil
	}
	liveMatchMu.Unlock()
	handlers, err := extractLiveProfileHandlersUncached(source, delayedKey, p)
	if err == nil {
		liveMatchMu.Lock()
		liveHandlersMemo.key, liveHandlersMemo.handlers = key, append([]string(nil), handlers...)
		liveMatchMu.Unlock()
	}
	return handlers, err
}

type liveHandlersKey struct {
	match   liveMatchKey
	delayed uint16
}

var liveHandlersMemo struct {
	key      liveHandlersKey
	handlers []string
}

func extractLiveProfileHandlersUncached(source string, delayedKey uint16,
	p LiveDecoderProfile) ([]string, error) {
	proxy := liveProfileProxy.FindStringSubmatch(source)
	if proxy == nil {
		return nil, fmt.Errorf("%s encrypted handler pool not found", p.Build)
	}
	tail := source[strings.Index(source, proxy[0]):]
	alphabet, poolBase := liveProfilePoolAlphaBase(tail)
	poolMod := liveProfilePoolMod.FindStringSubmatch(tail)
	poolCount := liveProfilePoolCount.FindStringSubmatch(tail)
	if alphabet == nil || poolBase == nil || poolMod == nil || poolCount == nil {
		return nil, fmt.Errorf("%s handler pool decoder shape not recognised", p.Build)
	}
	base, err := strconv.Atoi(poolBase[1])
	if err != nil {
		return nil, err
	}
	mod, err := strconv.Atoi(poolMod[1])
	if err != nil {
		return nil, err
	}
	count, err := strconv.Atoi(poolCount[1])
	if err != nil {
		return nil, err
	}
	if count != p.PoolCount || mod < 1 {
		return nil, fmt.Errorf("%s handler pool declares %d handlers, want %d",
			p.Build, count, p.PoolCount)
	}
	pool, err := parseUTF16JSON([]byte(proxy[1]))
	if err != nil {
		return nil, err
	}
	items := strings.Split(pool, proxy[2])
	if len(items) != count+1 {
		return nil, fmt.Errorf("expected %d handlers + prefix, got %d items", count, len(items))
	}
	delayedMark := UTF16Units(alphabet[1])
	if len(delayedMark) < 2 {
		return nil, fmt.Errorf("%s pool alphabet too short", p.Build)
	}
	decode := func(text string, key uint16) (string, error) {
		v, decodeErr := decodeLive904Pool(text, alphabet[1], base)
		if decodeErr != nil {
			return "", decodeErr
		}
		u := make([]uint16, len(v))
		for i, w := range v {
			u[i] = uint16(int32(w) ^ int32(uint32(key)+uint32(i%mod)))
		}
		return UTF16String(u), nil
	}
	// The original pops the trailing item on first access and uses it, decoded
	// with the constant key, as the shared handler prefix.
	prefix, err := decode(items[count], p.ConstKey)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(prefix, "return function(") {
		return nil, fmt.Errorf("unexpected %s handler function prefix %q", p.Build, prefix)
	}
	prefix = strings.TrimPrefix(prefix, "return ")
	handlers := make([]string, count)
	for i, text := range items[:count] {
		units := UTF16Units(text)
		if len(units) == 0 {
			return nil, fmt.Errorf("empty encrypted %s handler %d", p.Build, i)
		}
		// slice(0,-1) always drops the marker unit; its value only selects the key.
		key := p.ConstKey
		if units[len(units)-1] == delayedMark[1] {
			key = delayedKey
		}
		units = units[:len(units)-1]
		body, decodeErr := decode(UTF16String(units), key)
		if decodeErr != nil {
			return nil, fmt.Errorf("%s handler %d: %w", p.Build, i, decodeErr)
		}
		handlers[i] = prefix + body + "}"
		// Pure-Go syntax validation; a wrong delayed key must fail here rather
		// than yield apparently valid handler sources.
		if _, parseErr := parser.ParseFile(nil, fmt.Sprintf("handler-%d.js", i),
			"("+handlers[i]+")", 0); parseErr != nil {
			return nil, fmt.Errorf("%s handler %d does not parse with the supplied key: %w",
				p.Build, i, parseErr)
		}
	}
	return handlers, nil
}

// liveProfilePoolView is the parsed handler pool: the encrypted item texts, a
// decoder bound to this build's alphabet/base/mod, and which items carry the
// delayed-key marker.
type liveProfilePoolView struct {
	items   []string
	delayed []string
	decode  func(text string, key uint16) (string, error)
	// words is the key-independent radix decode of one item; mod is the
	// per-unit key offset modulus. Brute force decodes once and only XORs.
	words func(text string) ([]int64, error)
	mod   int
}

// liveProfilePool parses the pool once so callers need not repeat the regexes.
func liveProfilePool(source string, p LiveDecoderProfile) (*liveProfilePoolView, error) {
	proxy := liveProfileProxy.FindStringSubmatch(source)
	if proxy == nil {
		return nil, fmt.Errorf("%s encrypted handler pool not found", p.Build)
	}
	tail := source[strings.Index(source, proxy[0]):]
	alphabet, poolBase := liveProfilePoolAlphaBase(tail)
	poolMod := liveProfilePoolMod.FindStringSubmatch(tail)
	poolCount := liveProfilePoolCount.FindStringSubmatch(tail)
	if alphabet == nil || poolBase == nil || poolMod == nil || poolCount == nil {
		return nil, fmt.Errorf("%s handler pool decoder shape not recognised", p.Build)
	}
	base, err := strconv.Atoi(poolBase[1])
	if err != nil {
		return nil, err
	}
	mod, err := strconv.Atoi(poolMod[1])
	if err != nil {
		return nil, err
	}
	count, err := strconv.Atoi(poolCount[1])
	if err != nil {
		return nil, err
	}
	if count != p.PoolCount || mod < 1 {
		return nil, fmt.Errorf("%s handler pool declares %d handlers, want %d",
			p.Build, count, p.PoolCount)
	}
	blob, err := parseUTF16JSON([]byte(proxy[1]))
	if err != nil {
		return nil, err
	}
	items := strings.Split(blob, proxy[2])
	if len(items) != count+1 {
		return nil, fmt.Errorf("expected %d handlers + prefix, got %d items", count, len(items))
	}
	mark := UTF16Units(alphabet[1])
	if len(mark) < 2 {
		return nil, fmt.Errorf("%s pool alphabet too short", p.Build)
	}
	view := &liveProfilePoolView{items: items, mod: mod}
	view.words = func(text string) ([]int64, error) { return decodeLive904Pool(text, alphabet[1], base) }
	view.decode = func(text string, key uint16) (string, error) {
		v, decodeErr := decodeLive904Pool(text, alphabet[1], base)
		if decodeErr != nil {
			return "", decodeErr
		}
		u := make([]uint16, len(v))
		for i, w := range v {
			u[i] = uint16(int32(w) ^ int32(uint32(key)+uint32(i%mod)))
		}
		return UTF16String(u), nil
	}
	// slice(0,-1) always drops the marker unit; its value only selects the key.
	for _, text := range items[:count] {
		u := UTF16Units(text)
		if len(u) > 0 && u[len(u)-1] == mark[1] {
			view.delayed = append(view.delayed, UTF16String(u[:len(u)-1]))
		}
	}
	return view, nil
}

// ExtractLiveProfileScript decodes program, string table and handler pool for
// one build. It evaluates no JavaScript and starts no subprocess.
// DecodeLiveProfileHandlers decodes only the source-bound handler pool. Unlike
// program decoding it requires no historical clock bucket; it does not verify
// the encrypted program/checksum or execute any application code.
func DecodeLiveProfileHandlers(source string, delayedKey uint16, p LiveDecoderProfile) ([]string, error) {
	return extractLiveProfileHandlers(source, delayedKey, p)
}

func ExtractLiveProfileScript(source string, at time.Time, delayedKey uint16,
	p LiveDecoderProfile) (*LiveExtraction, error) {
	r, err := DecodeLiveProfileProgram(source, at, p)
	if err != nil {
		return nil, err
	}
	handlers, err := extractLiveProfileHandlers(source, delayedKey, p)
	if err != nil {
		return nil, err
	}
	r.HandlerKey = delayedKey
	r.Handlers = handlers
	return r, nil
}

// BruteForceLiveDelayedKey recovers a build's run-time delayed handler key by
// the only test the original offers: every delayed handler body must decode to
// printable ASCII AND parse. For 904 that left exactly one candidate out of
// 65,536 (a parse-only test leaves 41,993). It needs no decoded program, so it
// works on a build whose clock bucket has expired.
//
// Parsing all handlers for all 65,536 keys is far too slow to be useful, so a
// key is first screened on ONE delayed handler's printable-ASCII shape and only
// a surviving key pays for the full decode-and-parse of every handler. The
// accepted set is therefore identical to the exhaustive test, just cheaper.
func BruteForceLiveDelayedKey(source string, p LiveDecoderProfile) ([]uint16, error) {
	if !p.matches(source) {
		return nil, fmt.Errorf("source does not match the %s decoder profile", p.Build)
	}
	pool, err := liveProfilePool(source, p)
	if err != nil {
		return nil, err
	}
	if len(pool.delayed) == 0 {
		return nil, fmt.Errorf("%s pool has no delayed handlers to key", p.Build)
	}
	// The radix decode does not depend on the key, so it runs once; each key
	// then only XORs, stopping at the first unit that is not printable ASCII
	// (same screen as livePrintableASCII, ~1,000x less work). Survivors still
	// get the full every-handler-parses check below.
	// Every delayed handler must screen printable, not only the first: a key
	// that passes one body by chance then fails the next in a few units,
	// which is far cheaper than the goja parse a survivor costs.
	all := make([][]int64, 0, len(pool.delayed))
	for _, item := range pool.delayed {
		words, err := pool.words(item)
		if err != nil {
			return nil, err
		}
		all = append(all, words)
	}
	if hits := liveScanDelayedKeys(source, p, pool.mod, all); len(hits) != 0 {
		return hits, nil
	}
	// Fallback: the older first-handler-only screen, in case some build ever
	// ships a delayed body with a non-ASCII unit.
	if hits := liveScanDelayedKeys(source, p, pool.mod, all[:1]); len(hits) != 0 {
		return hits, nil
	}
	return nil, fmt.Errorf("no %s delayed key makes every handler parse", p.Build)
}

func liveScanDelayedKeys(source string, p LiveDecoderProfile, mod int, all [][]int64) []uint16 {
	hits := []uint16{}
	for key := 0; key < 1<<16; key++ {
		printable := len(all[0]) > 0
		for _, words := range all {
			if !printable {
				break
			}
			for i, w := range words {
				c := uint16(int32(w) ^ int32(uint32(key)+uint32(i%mod)))
				if c < 0x20 || c > 0x7e {
					if c != '\n' && c != '\t' && c != '\r' {
						printable = false
						break
					}
				}
			}
		}
		if !printable {
			continue
		}
		if _, fullErr := extractLiveProfileHandlers(source, uint16(key), p); fullErr == nil {
			hits = append(hits, uint16(key))
		}
	}
	return hits
}

// liveProfilePoolAlphaBase reads the pool decode call `<f>(<x>,<alpha>,<base>).map`
// and then that alphabet's own `var <alpha>="...";`. Both results keep the old
// shape: alphabet[1] is its text, base[1] the radix. nil, nil if either is absent.
func liveProfilePoolAlphaBase(tail string) (alphabet, base []string) {
	call := liveProfilePoolBase.FindStringSubmatch(tail)
	if call == nil {
		return nil, nil
	}
	alphabet = regexp.MustCompile(`var ` + regexp.QuoteMeta(call[1]) + `="([^"\r\n]+)";`).FindStringSubmatch(tail)
	if alphabet == nil {
		return nil, nil
	}
	return alphabet, []string{call[0], call[2]}
}
