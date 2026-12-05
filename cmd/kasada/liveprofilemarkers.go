package main

// liveProfileMarkers reports, for one or more ips.js sources, what each of the
// decoder-profile patterns matches. It exists because a build rotation (522 ->
// 904 -> 917) changes a handful of prelude constants and the extractor's
// single "unsupported profile" error hides which ones. Reading the source
// through the same regular expressions the extractor uses keeps the Go side
// the only reader of the untrusted script: nothing is evaluated.
import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// liveProfilePatterns mirror the extractor's anchors plus the three markers a
// build change is expected to move. Each entry reports every distinct match.
var liveProfilePatterns = []struct{ label, pattern string }{
	{"operand_tags", `var g=\[[0-9,]+\]`},
	{"bucket_checksum", `f=(\d{8,12})`},
	{"checksum_window", `s\.length===(\d+)`},
	{"bucket_factor", `i=\[Math\.round\(\+new Date/(\d+)\)\*([a-z])\]`},
	{"bucket_try_offsets", `\[i\[0\],i\[0\]-([a-z]),i\[0\]\+([a-z])\]`},
	{"encoded_var", `var F="`},
	{"alphabet_call", `var t=A\(F,"[^"]{20,80}",(\d+)\)`},
	{"pool_alphabet_len", `var T="([^"]+)";`},
	{"pool_base", `d\(_,T,(\d+)\)\.map`},
	{"pool_mod", `String\.fromCharCode\(S\^C\+R%(\d+)\)`},
	{"pool_count", `Array\.from\(\{length:(\d+)\}`},
	{"const_key", `C=(\d+)[,;]`},
	{"handler_prefix", `return function\(([a-z,]+)\)\{`},
	{"tail_arith", `\d+\+\d+[-+]\d+(?:[-+]\d+){5,9}`},
	{"const_key_assign", `[,;(]C=([0-9+\- ]{2,64}|\d+)[,;)]`},
	{"bucket_factor_assign", `[,;(]a=(\d{1,3})[,;)]`},
	{"factor_near_clock", `18000081\)\*a\],.{0,80}`},
	{"key_near_pool", `R%\d+\).{0,40}|.{0,60}S\^C\+R%`},
	{"const_key_binding", `var C=a\?E:([^;]{1,120});`},
	{"delayed_key_binding", `var E=t\[([^\]]{1,40})\]`},
	{"checksum_offset", `for\(var _=(-?\d[\d+\-]{0,120}),M=new TextEncoder`},
	{"checksum_prime", `_\^=M\[l\],_\*=(-?\d[\d+\-]{0,120});if\(_>>>=0`},
	{"string_unit_xform", `[&|]\s*0xffffffc0|\&4294967232|\*41\&63|\*(\d+)\&63`},
	{"record_offset", `\[[a-z]\+[A-Za-z]\.indexOf\("\."\)\]\^?[A-Za-z]?`},
	{"record_h", `[A-Z]=[a-z]\+\(""\+!?!?\w+\)\.length|[A-Z]=[a-z]\+\d`},
	{"splice_record", `[A-Z]=[a-z]\.splice\([^)]{1,40}\)`},
	{"rand_letters", `fromCharCode\(9[0-9]\+|toString\(36\)|97\+Math\.floor`},
	{"u_reader_sig", `var U=function [a-z]\(([a-z,]+)\)\{`},
	{"g_after_u", `;var g=\[`},
	{"proxy_prefix_sum", `new Proxy\(Array\.from\(String\(`},
	{"delayed_marker", `\.slice\(0,-1\)`},
}

func liveProfileMarkers(inputs []string, out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	report := map[string]any{}
	for _, in := range inputs {
		b, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		src := string(b)
		one := map[string]any{"bytes": len(b), "sha256": digest(b)}
		for _, p := range liveProfilePatterns {
			re := regexp.MustCompile(p.pattern)
			seen, list := map[string]int{}, []string{}
			for _, m := range re.FindAllString(src, -1) {
				if len(m) > 96 {
					m = m[:96] + "…"
				}
				if seen[m] == 0 {
					list = append(list, m)
				}
				seen[m]++
			}
			one[p.label] = map[string]any{"distinct": list, "total": len(re.FindAllStringIndex(src, -1))}
		}
		one["arith"] = liveArithContext(src)
		report[filepath.Base(in)] = one
		fmt.Printf("== %s (%d bytes)\n", filepath.Base(in), len(b))
		for _, p := range liveProfilePatterns {
			r := one[p.label].(map[string]any)
			fmt.Printf("  %-20s x%-4d %s\n", p.label, r["total"], strings.Join(r["distinct"].([]string), " | "))
		}
	}
	return writeJSON(filepath.Join(out, "profile-markers.json"), report)
}

// liveArithContext finds every long +/- integer sum in the source, evaluates
// it the way JavaScript would (binary64, then the int32 and uint16 views the
// pool key is consumed through), and prints the 70 units on either side so the
// binding the sum feeds is visible without reading the untrusted file by hand.
func liveArithContext(src string) []map[string]any {
	re := regexp.MustCompile(`\d+(?:[-+]\d+){6,12}`)
	rows := []map[string]any{}
	for _, loc := range re.FindAllStringIndex(src, -1) {
		expr := src[loc[0]:loc[1]]
		var sum float64
		sign, num := 1.0, ""
		flush := func() {
			if num != "" {
				var v float64
				fmt.Sscanf(num, "%g", &v)
				sum += sign * v
				num = ""
			}
		}
		for _, c := range expr {
			switch c {
			case '+':
				flush()
				sign = 1
			case '-':
				flush()
				sign = -1
			default:
				num += string(c)
			}
		}
		flush()
		lo, hi := loc[0]-70, loc[1]+70
		if lo < 0 {
			lo = 0
		}
		if hi > len(src) {
			hi = len(src)
		}
		rows = append(rows, map[string]any{
			"expr_len": len(expr), "sum_f64": sum, "sum_int32": int32(int64(sum)),
			"sum_uint16": uint16(int64(sum)), "before": src[lo:loc[0]], "after": src[loc[1]:hi],
		})
	}
	return rows
}
