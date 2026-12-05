package vm

import (
	"math"
	"math/rand"
	"strings"
	"testing"
)

// The hand-written scanner must accept exactly what the regexp accepts.
func TestIsDecimalLiteralMatchesRegexp(t *testing.T) {
	cases := []string{"", "+", "-", ".", "+.", "1", "-1", "+1", "1.", ".1", "1.1", "1e", "1e5", "1E+5",
		"1e-5", ".e5", "1.e5", ".5e5", "Infinity", "-Infinity", "+Infinity", "Infinityx", "infinity",
		"1..2", "1e5.5", "0x10", "12a", "a12", "--1", "1e+-5", "007", "0.0e0"}
	alphabet := []byte("0123456789.eE+-Ix")
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 200000; n++ {
		b := make([]byte, rng.Intn(8))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		cases = append(cases, string(b))
	}
	for _, s := range cases {
		if got, want := isDecimalLiteral(s), decimalLiteral.MatchString(s); got != want {
			t.Fatalf("isDecimalLiteral(%q) = %v, regexp %v", s, got, want)
		}
	}
}

func TestStringToNumberDigitFastPath(t *testing.T) {
	for s, want := range map[string]float64{"0": 0, "7": 7, "007": 7, "123456789012345": 123456789012345,
		" 42 ": 42, "1234567890123456": 1234567890123456, "9007199254740993": 9007199254740992} {
		if got := stringToNumber(s); got != want || math.Signbit(got) {
			t.Fatalf("stringToNumber(%q) = %v, want %v", s, got, want)
		}
	}
}

// encryptBlockNative (the JS-number fast path of the cipher module) must agree
// with liveCipherBlock, the int32 port verified against Node/Frida/goja.
func TestEncryptBlockNativeMatchesCipherPort(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for n := 0; n < 20000; n++ {
		var key [4]int32
		var fkey [4]float64
		for i := range key {
			key[i] = int32(rng.Uint32())
			fkey[i] = float64(key[i])
		}
		block := [2]int32{int32(rng.Uint32()), int32(rng.Uint32())}
		want := liveCipherBlock(key, block, false)
		left, right := encryptBlockNative(fkey, float64(block[0]), float64(block[1]))
		if left != float64(want[0]) || right != float64(want[1]) {
			t.Fatalf("block %v key %v: native %v,%v want %v", block, key, left, right, want)
		}
	}
}

func TestLiveFindEncodedMatchesRegexp(t *testing.T) {
	// Name-agnostic since the 2026-11-17 rotation (§11.115): any identifier,
	// value longer than liveEncodedMinLen.
	long, short := strings.Repeat("a", liveEncodedMinLen+1), strings.Repeat("b", liveEncodedMinLen)
	cases := []string{"", `var F=""`, `var F="a"`, `var F="` + short + `"`, `var F="` + long + `"`,
		`var H="` + long + `"`, `var $a_9="` + long + `"`, `var ="` + long + `"`, `var F ="` + long + `"`,
		`x var O="length";var T="` + short + `";var H="` + long + `"c var F="` + long + `z"`,
		"var F=\"" + long + "\nb\" var q=\"" + long + "z\"", `var F="` + long,
		`var F=var G="` + long + `"`, "var F=\"" + long + "\r\"var F=\"" + long + "ok\"",
		`var var="` + long + `"`, `var F="` + short + `"var F="` + long + `"`}
	for _, s := range cases {
		got, want := liveFindEncoded(s), liveProfileEncoded.FindStringSubmatch(s)
		if strings.Join(got, "|") != strings.Join(want, "|") || (got == nil) != (want == nil) {
			t.Fatalf("liveFindEncoded(%q) = %q, regexp %q", s, got, want)
		}
	}
}
