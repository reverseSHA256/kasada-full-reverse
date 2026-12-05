package vm

import (
	"math"
	"testing"
)

// Opaque predicates copied from served readers (twitch/sso, 2026-10-26/27),
// with the value V8 gives (checked in Node v24.21.0).
func TestOpaqueEvaluatorMatchesV8(t *testing.T) {
	cases := []struct {
		src  string
		want any
	}{
		{`"WHkkK".search(/k/)===2||(Math.ceil(0)|0)===0?(~~Math.SQRT2-~~Math.SQRT2|1)!==~~Math.SQRT2-~~Math.SQRT2+1-(~~Math.SQRT2-~~Math.SQRT2&1):!(/^$/.test("")&&Math.pow(3,5)!==243)`, false},
		{`(-(["a","b","c"].length&0)===~(["a","b","c"].length&0)+1?0:1)!=0`, false},
		{`[/Lpqmf/.exec("Tuj"),void 0][0]`, nil},
		{`[JSON.parse("null"),null][0]`, nil},
		{`Object.getPrototypeOf(Object.prototype)`, nil},
		{`+(function(){var L=17,d=55;return L+d===72})()`, 1.0},
		{`Math.min.apply(null,[11,79,62])===11`, true},
		{`[].concat([79,10,85]).length===3&&1||0`, 1.0},
		{`[2,2,1].join("p").length!==5`, false},
		{`parseInt("54",8)===44`, true},
		{`(Date.now()&0)===0`, true},
		{`t.$x===void 0?t.$x=Math.round(2.5):t.$x`, 3.0},
		{`typeof[]!="object"`, false},
		{`"Z".replace(/Z/,"")+"a"`, "a"},
		{`-1>>>0===4294967295`, true},
		{`isFinite(24)`, true},
	}
	for _, c := range cases {
		v, err := opqEvalWith(c.src, []string{"t"})
		if err != nil {
			t.Fatalf("%s: %v", c.src, err)
		}
		var got any
		switch v.k {
		case opqBool:
			got = v.b
		case opqNum:
			got = v.n
		case opqStr:
			got = v.s
		case opqNull, opqUndef:
			got = nil
		}
		if f, ok := c.want.(float64); ok && v.k == opqNum && (got.(float64) == f || math.IsNaN(f)) {
			continue
		}
		if got != c.want {
			t.Fatalf("%s = %v, want %v", c.src, got, c.want)
		}
	}
}
