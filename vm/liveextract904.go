package vm

import (
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dop251/goja/parser"
)

// Build j-1.2.904 replaces the 522 live decoder prelude. Observed in the
// ORIGINAL source and confirmed by running it under Node
// (evidence/2026-10-19/ips904/):
//
//   - A(F, alphabet, 47) buckets the clock as Math.round(now/18000081)*12 and
//     tries [b, b-12, b+12]; 522 used a factor of 5.
//   - every decoded word has a per-word amount subtracted, taken from an inner
//     Proxy over Array.from(String(bucket), Number): index (k mod n) returns the
//     PREFIX SUM of the first (k mod n) digits, not the digit itself as in 522.
//   - the bucket is accepted when the FNV-1a-shaped checksum (binary64 products,
//     int32 xor) over the first 19 decoded words equals 3307601149; 522 checked
//     13 words against 1145383136.
//   - the operand tag array is g=[38,40,20,44,6,22]. Probed in the original U
//     reader (probe-u-tags.js): 38 null, 40 double, 20 false, 44 undefined,
//     6 string, 22 true. The spliced string record therefore carries tag g[4]=6,
//     where 522 carried g[0]=14.
//   - the handler pool holds 186 encrypted handlers plus a trailing prefix,
//     radix alphabet T (61 units) at base 49, char key C+(i mod 25); C is the
//     constant 72 unless the item ends in T[1], in which case it is the delayed
//     key the VM installs at run time through u[<non-numeric>](value).
const (
	live904BucketFactor  = 12
	live904ChecksumWords = 19
	live904Checksum      = 3307601149
	live904StringTag     = 6
	live904ConstKey      = 72
	live904Handlers      = 186
)

var (
	live904EncodedPattern  = regexp.MustCompile(`var F="([^"\r\n]+)"`)
	live904AlphabetPattern = regexp.MustCompile(`var t=A\(F,"([^"\r\n]+)",(\d+)\)`)
	live904ProxyPattern    = regexp.MustCompile(`[A-Za-z_$][\w$]*=new Proxy\(("[^"\r\n]+")\.split\("([^"\r\n]+)"\),`)
	live904PoolAlphabet    = regexp.MustCompile(`var T="([^"\r\n]+)";`)
	live904PoolBase        = regexp.MustCompile(`d\(_,T,(\d+)\)\.map`)
	live904PoolMod         = regexp.MustCompile(`String\.fromCharCode\(S\^C\+R%(\d+)\)`)
	live904PoolCount       = regexp.MustCompile(`Array\.from\(\{length:(\d+)\}`)
)

// live904DigitPrefixSums returns the per-word subtraction table of the bucket:
// entry k is the sum of the first k decimal digits of the bucket.
func live904DigitPrefixSums(bucket int64) ([]int64, error) {
	digits := strconv.FormatInt(bucket, 10)
	if strings.HasPrefix(digits, "-") {
		// Array.from("-…", Number) yields NaN for the sign; the original would
		// propagate NaN words rather than decode.
		return nil, fmt.Errorf("unsupported pre-epoch bucket %d", bucket)
	}
	sums := make([]int64, len(digits))
	var running int64
	for i := 0; i < len(digits); i++ {
		sums[i] = running
		running += int64(digits[i] - '0')
	}
	return sums, nil
}

// decodeLive904Words is the original c() inner decoder for one bucket. It
// returns nil (no error) when the 19-word checksum rejects the bucket, exactly
// as the original returns undefined and the caller tries the next bucket.
func decodeLive904Words(encoded string, alphabet string, base int, bucket int64) ([]int64, error) {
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
	sums, err := live904DigitPrefixSums(bucket)
	if err != nil {
		return nil, err
	}
	input := UTF16Units(encoded)
	words := make([]int64, 0, len(input))
	checked := false
	for pos := 0; pos < len(input); {
		// The original tests the checksum at the top of the outer loop, so it
		// only runs when a 20th word is still pending.
		if !checked && len(words) == live904ChecksumWords {
			checked = true
			if liveChecksum(words[:live904ChecksumWords]) != live904Checksum {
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

// decodeLive904Pool is the original d() radix decoder: no bucket subtraction.
func decodeLive904Pool(encoded, alphabet string, base int) ([]int64, error) {
	chars := UTF16Units(alphabet)
	radix := len(chars) - base
	if base < 1 || radix <= 1 {
		return nil, fmt.Errorf("invalid pool alphabet/base")
	}
	digits := map[uint16]int{}
	for i, ch := range chars {
		if _, ok := digits[ch]; ok {
			return nil, fmt.Errorf("duplicate pool alphabet unit")
		}
		digits[ch] = i
	}
	input := UTF16Units(encoded)
	words := []int64{}
	for pos := 0; pos < len(input); {
		value, factor := float64(0), float64(1)
		for consumed := 0; ; consumed++ {
			if pos >= len(input) || consumed > 64 {
				return nil, fmt.Errorf("truncated/oversized pool word")
			}
			digit := digits[input[pos]]
			pos++
			d := digit
			if digit >= base {
				d = digit%base + base
			}
			value += factor * float64(d)
			if math.IsInf(value, 0) || value > 1<<53 {
				return nil, fmt.Errorf("pool word exceeds exact integer range")
			}
			if digit < base {
				words = append(words, int64(toInt32(value)))
				break
			}
			factor *= float64(radix)
		}
	}
	return words, nil
}

// ExtractLive904Script ports the build j-1.2.904 live ips.js decoder and
// encrypted handler pool. It evaluates no JavaScript and starts no subprocess.
// The profile gate requires the observed 904 constants so that a different
// build fails loudly instead of decoding into plausible nonsense.
func ExtractLive904Script(source string, at time.Time, delayedKey uint16) (*LiveExtraction, error) {
	enc := live904EncodedPattern.FindStringSubmatch(source)
	alpha := live904AlphabetPattern.FindStringSubmatch(source)
	if enc == nil || alpha == nil ||
		!strings.Contains(source, "var g=[38,40,20,44,6,22]") ||
		!strings.Contains(source, "f=3307601149") ||
		!strings.Contains(source, "i=[Math.round(+new Date/18000081)*a]") ||
		!strings.Contains(source, "s.length===19") {
		return nil, fmt.Errorf("unsupported live ips.js 904 decoder profile")
	}
	base, err := strconv.Atoi(alpha[2])
	if err != nil {
		return nil, err
	}
	center := int64(math.Floor(float64(at.UnixMilli())/18000081+0.5)) * live904BucketFactor
	var words []int64
	var bucket int64
	for _, candidate := range []int64{center, center - live904BucketFactor, center + live904BucketFactor} {
		decoded, err := decodeLive904Words(enc[1], alpha[1], base, candidate)
		if err != nil {
			return nil, err
		}
		if decoded != nil {
			words, bucket = decoded, candidate
			break
		}
	}
	if words == nil {
		return nil, fmt.Errorf("904 time-bucket checksum failed for current/adjacent buckets")
	}
	// y = t[c + L.indexOf(".")] ^ H, where L is 28 random lowercase letters so
	// indexOf(".") is -1, and H = c + ("" + true).length.
	count := len(words)
	offset := int(int32(words[count-1]) ^ int32(count+4))
	if offset < 0 || offset+1 >= count {
		return nil, fmt.Errorf("invalid 904 string record offset %d", offset)
	}
	if words[offset] != live904StringTag {
		return nil, fmt.Errorf("904 string record tag %d, want %d", words[offset], live904StringTag)
	}
	length := int(words[offset+1])
	end := offset + length + 2
	if length < 0 || end > count {
		return nil, fmt.Errorf("invalid 904 string record length %d", length)
	}
	units := make([]uint16, length)
	for i, w := range words[offset+2 : end] {
		units[i] = uint16(uint32(w)&0xffffffc0 | uint32(w)*41&63)
	}
	table := UTF16String(units)
	program := append(append([]int64{}, words[:offset]...), words[end:]...)

	handlers, err := extractLive904Handlers(source, delayedKey)
	if err != nil {
		return nil, err
	}
	return &LiveExtraction{
		SourceSHA256:  fmt.Sprintf("%x", sha256.Sum256([]byte(source))),
		Program:       Program{Ints: program, StringTable: &table},
		OriginalWords: count,
		StringOffset:  offset,
		Bucket:        bucket,
		HandlerKey:    delayedKey,
		Handlers:      handlers,
	}, nil
}

func extractLive904Handlers(source string, delayedKey uint16) ([]string, error) {
	proxy := live904ProxyPattern.FindStringSubmatch(source)
	if proxy == nil {
		return nil, fmt.Errorf("904 encrypted handler pool not found")
	}
	tail := source[strings.Index(source, proxy[0]):]
	alphabet := live904PoolAlphabet.FindStringSubmatch(tail)
	poolBase := live904PoolBase.FindStringSubmatch(tail)
	poolMod := live904PoolMod.FindStringSubmatch(tail)
	poolCount := live904PoolCount.FindStringSubmatch(tail)
	if alphabet == nil || poolBase == nil || poolMod == nil || poolCount == nil {
		return nil, fmt.Errorf("904 handler pool decoder shape not recognised")
	}
	// The constant handler key is written as an obfuscated sum; gate on the
	// exact expression rather than re-deriving arithmetic from the source.
	if !strings.Contains(tail, "23+54-60+21-8-26+30+72-17-17") {
		return nil, fmt.Errorf("904 constant handler key expression not recognised")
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
	if count != live904Handlers || mod < 1 {
		return nil, fmt.Errorf("904 handler pool declares %d handlers, want %d", count, live904Handlers)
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
		return nil, fmt.Errorf("904 pool alphabet too short")
	}
	decode := func(text string, key uint16) (string, error) {
		v, err := decodeLive904Pool(text, alphabet[1], base)
		if err != nil {
			return "", err
		}
		u := make([]uint16, len(v))
		for i, w := range v {
			u[i] = uint16(int32(w) ^ int32(uint32(key)+uint32(i%mod)))
		}
		return UTF16String(u), nil
	}
	// The original pops the trailing item on first access and uses it, decoded
	// with the constant key, as the shared handler prefix.
	prefix, err := decode(items[count], live904ConstKey)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(prefix, "return function(") {
		return nil, fmt.Errorf("unexpected 904 handler function prefix %q", prefix)
	}
	prefix = strings.TrimPrefix(prefix, "return ")
	handlers := make([]string, count)
	for i, text := range items[:count] {
		units := UTF16Units(text)
		if len(units) == 0 {
			return nil, fmt.Errorf("empty encrypted 904 handler %d", i)
		}
		// slice(0,-1) always drops the marker unit; its value only selects the key.
		key := uint16(live904ConstKey)
		if units[len(units)-1] == delayedMark[1] {
			key = delayedKey
		}
		units = units[:len(units)-1]
		body, err := decode(UTF16String(units), key)
		if err != nil {
			return nil, fmt.Errorf("904 handler %d: %w", i, err)
		}
		handlers[i] = prefix + body + "}"
		// Pure-Go syntax validation; a wrong delayed key must fail here rather
		// than yield apparently valid handler sources.
		if _, err := parser.ParseFile(nil, fmt.Sprintf("handler-%d.js", i), "("+handlers[i]+")", 0); err != nil {
			return nil, fmt.Errorf("904 handler %d does not parse with the supplied key: %w", i, err)
		}
	}
	return handlers, nil
}

// ExtractLiveAnyScript picks the live decoder profile from the source itself,
// so callers need not know the build. Each profile keeps its own constant gate,
// so an unseen build is rejected by both rather than mis-decoded by one.
func ExtractLiveAnyScript(source string, at time.Time, handlerKey uint16) (*LiveExtraction, error) {
	if strings.Contains(source, "var g=[38,40,20,44,6,22]") {
		return ExtractLive904Script(source, at, handlerKey)
	}
	return ExtractLiveScript(source, at, handlerKey)
}
