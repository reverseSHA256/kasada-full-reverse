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

type LiveExtraction struct {
	SourceSHA256  string   `json:"source_sha256"`
	Program       Program  `json:"program"`
	OriginalWords int      `json:"original_words"`
	StringOffset  int      `json:"string_offset"`
	TimeKey       int64    `json:"time_key"`
	Bucket        int64    `json:"bucket,omitempty"`
	HandlerKey    uint16   `json:"handler_key"`
	Handlers      []string `json:"handlers"`
}

// decodeLiveRadix is the original d() digit accumulator. The original operates
// on JavaScript string code units. Keep that distinction for non-ASCII alphabets.
func decodeLiveRadix(encoded, alphabet string, base int) ([]int64, error) {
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
	input := UTF16Units(encoded)
	words := []int64{}
	for pos := 0; pos < len(input); {
		value, factor := float64(0), float64(1)
		for consumed := 0; ; consumed++ {
			if pos >= len(input) || consumed > 32 {
				return nil, fmt.Errorf("truncated/oversized encoded word")
			}
			digit, ok := digits[input[pos]]
			if !ok {
				return nil, fmt.Errorf("unknown encoded unit at %d", pos)
			}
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
				words = append(words, int64(toInt32(value)))
				break
			}
			factor *= float64(radix)
		}
	}
	return words, nil
}

// The shipped checksum uses JS floating multiplication, NOT Math.imul and
// not wrapping integer FNV-1a. Preserve binary64 rounding after each product.
func liveChecksum(words []int64) uint32 {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = strconv.FormatInt(w, 10)
	}
	state := float64(2166136261)
	for _, b := range []byte(strings.Join(parts, ",")) {
		state = float64(toInt32(state)^int32(b)) * 16777619
	}
	return toUint32(state)
}

var liveEncodedPattern = regexp.MustCompile(`var F="([^"\r\n]+)"`)
var liveAlphabetPattern = regexp.MustCompile(`var t=A\(F,"([^"\r\n]+)",(\d+)\)`)
var liveProxyPattern = regexp.MustCompile(`[A-Za-z_$][\w$]*=new Proxy\(("[^"\r\n]+")\.split\("([^"\r\n]+)"\),`)

// ExtractLiveScript ports the observed time-keyed live ips.js decoder and
// encrypted handler pool. It never evaluates JavaScript or starts a subprocess.
// This explicit profile requires the observed checksum, tags and wrapper; it
// does not silently apply the old p.js opcode table to these superinstructions.
func ExtractLiveScript(source string, at time.Time, handlerKey uint16) (*LiveExtraction, error) {
	enc, alpha := liveEncodedPattern.FindStringSubmatch(source), liveAlphabetPattern.FindStringSubmatch(source)
	if enc == nil || alpha == nil || !strings.Contains(source, "var g=[14,2,44,8,20,26]") || !strings.Contains(source, "f=1145383136") {
		return nil, fmt.Errorf("unsupported live ips.js decoder profile")
	}
	base, err := strconv.Atoi(alpha[2])
	if err != nil {
		return nil, err
	}
	raw, err := decodeLiveRadix(enc[1], alpha[1], base)
	if err != nil {
		return nil, err
	}
	if len(raw) < 14 {
		return nil, fmt.Errorf("missing decoder checksum prefix")
	}
	timeKey := int64(math.Floor(float64(at.UnixMilli())/18000081+0.5)) * 5
	var words []int64
	var found int64
	for _, key := range []int64{timeKey, timeKey - 5, timeKey + 5} {
		digits := strconv.FormatInt(key, 10)
		if strings.HasPrefix(digits, "-") {
			return nil, fmt.Errorf("unsupported pre-epoch time key")
		}
		candidate := make([]int64, len(raw))
		for i, w := range raw {
			candidate[i] = w - int64(digits[i%len(digits)]-'0')
		}
		if liveChecksum(candidate[:13]) == 1145383136 {
			words = candidate
			found = key
			break
		}
	}
	if words == nil {
		return nil, fmt.Errorf("time-key checksum failed for current/adjacent buckets")
	}
	last := words[len(words)-1]
	offset := int(int32(last) ^ int32(len(words)+4))
	if offset < 0 || offset+1 >= len(words) || words[offset] != 14 {
		return nil, fmt.Errorf("invalid live string record offset %d", offset)
	}
	length := int(words[offset+1])
	end := offset + length + 2
	if length < 0 || end > len(words)-1 {
		return nil, fmt.Errorf("invalid live string record length")
	}
	units := make([]uint16, length)
	for i, w := range words[offset+2 : end] {
		units[i] = uint16(uint32(w)&0xffffffc0 | uint32(w)*41&63)
	}
	table := UTF16String(units)
	program := append(append([]int64{}, words[:offset]...), words[end:]...)
	proxy := liveProxyPattern.FindStringSubmatch(source)
	if proxy == nil {
		return nil, fmt.Errorf("encrypted handler pool not found")
	}
	pool, err := parseUTF16JSON([]byte(proxy[1]))
	if err != nil {
		return nil, err
	}
	items := strings.Split(pool, proxy[2])
	if len(items) != 190 {
		return nil, fmt.Errorf("expected 189 handlers + prefix, got %d", len(items))
	}
	const alphabet = "qa1euBgZbTJIfL0Ontk7Cdhv4XDip2NoS8UVY5rwyz3xQH6jAWF9RsGmMKPlE"
	decode := func(text string, key uint16) (string, error) {
		v, err := decodeLiveRadix(text, alphabet, 46)
		if err != nil {
			return "", err
		}
		u := make([]uint16, len(v))
		for i, w := range v {
			u[i] = uint16(w) ^ uint16(uint32(key)+uint32(i%11))
		}
		return UTF16String(u), nil
	}
	prefix, err := decode(items[189], 26)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(prefix, "return function(") {
		return nil, fmt.Errorf("unexpected handler function prefix")
	}
	prefix = strings.TrimPrefix(prefix, "return ")
	handlers := make([]string, 189)
	for i, text := range items[:189] {
		if len(text) == 0 {
			return nil, fmt.Errorf("empty encrypted handler %d", i)
		}
		key := uint16(26)
		if text[len(text)-1] == alphabet[1] {
			key = handlerKey
		}
		body, err := decode(text[:len(text)-1], key)
		if err != nil {
			return nil, fmt.Errorf("handler %d: %w", i, err)
		}
		handlers[i] = prefix + body + "}"
		// Syntax validation is pure Go; no JavaScript is evaluated. A wrong
		// delayed key must fail here rather than emit apparently valid handlers.
		if _, err := parser.ParseFile(nil, fmt.Sprintf("handler-%d.js", i), "("+handlers[i]+")", 0); err != nil {
			return nil, fmt.Errorf("handler %d does not parse with the supplied key: %w", i, err)
		}
	}
	return &LiveExtraction{SourceSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), Program: Program{Ints: program, StringTable: &table}, OriginalWords: len(words), StringOffset: offset, TimeKey: found, HandlerKey: handlerKey, Handlers: handlers}, nil
}
