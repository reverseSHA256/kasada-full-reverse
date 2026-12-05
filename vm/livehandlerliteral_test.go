package vm

import "testing"

func TestLiveLiteralHandlerGrammarsRejectChangedEffects(t *testing.T) {
	for _, source := range []string{
		`function(n,e,a,v,i,o){var v="label",i=e(n);a(n,i[v]);e(n)}`,
		`function(n,e,a,v,i,o){var v="label";a(n,v+e(n)-e(n)+e(n))}`,
		`function(n,e,a,v,i,o){var i="label";n.R[0]=e(n);var o=v(n),r=e(n);a(n,{l:i,X:r,O:o,extra:e(n)})}`,
		`function(n,e,a,v,i,o){var v="\ud800",i=e(n);a(n,i[v])}`,
	} {
		if _, ok := CompileLiveHandler(source); ok {
			t.Fatalf("changed/unestablished literal source accepted: %s", source)
		}
	}
	for _, source := range []string{
		`function(n,e,a,v,i,o){var v="a\"b",i=e(n);a(n,i[v])}`,
		`function(n,e,a,v,i,o){var v="arbitrary data";a(n,v+e(n)+e(n)+e(n))}`,
		`function(n,e,a,v,i,o){var i="arbitrary data";n.R[0]=e(n);var o=v(n),r=e(n);a(n,{l:i,X:r,O:o})}`,
	} {
		if _, ok := CompileLiveHandler(source); !ok {
			t.Fatalf("complete established literal grammar refused: %s", source)
		}
	}
}
