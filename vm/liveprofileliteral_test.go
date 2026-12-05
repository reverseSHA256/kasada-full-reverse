package vm

import (
	"regexp"
	"strings"
	"testing"
)

// The gate's shapes. The unit transform is still a plain substring test and
// must be exactly the literal its regexp spells. Since the 2026-11-17 rotation
// (§11.115) the record-offset and splice shapes are name-agnostic regexps run
// around a literal anchor: each must accept, in full, both the pre-rotation
// text (the literals this test used to pin) and the rotated text, must contain
// its anchor, and must refuse a different register field or a mangled shape.
func TestLiveProfileLiteralShapes(t *testing.T) {
	if regexp.QuoteMeta(liveProfileUnitXformText) != liveProfileUnitXform.String() {
		t.Fatalf("literal %q != regexp %q", liveProfileUnitXformText, liveProfileUnitXform.String())
	}
	for _, c := range []struct {
		re     *regexp.Regexp
		anchor string
		accept []string
		refuse []string
	}{
		{liveProfileRecordOff, liveProfileRecordOffAnchor,
			[]string{`[c+L.indexOf(".")]^H`, `[f+L.indexOf(".")]^p`},
			[]string{`[c+M.indexOf(".")]^H`, `[c+L.indexOf(",")]^H`, `[c+L.indexOf(".")]+H`}},
		{liveProfileSplice("R"), liveProfileSpliceAnchor,
			[]string{"K=t.splice(y,t[y+I.R[0]]+2)", "X=t.splice(m,t[m+A.R[0]]+2)"},
			[]string{"K=t.splice(y,t[y+I.Q[0]]+2)", "K=u.splice(y,u[y+I.R[0]]+2)", "K=t.splice(y,t[y+I.R[0]]+3)"}},
		{liveProfileSplice("H"), liveProfileSpliceAnchor,
			[]string{"X=t.splice(m,t[m+A.H[0]]+2)"},
			[]string{"X=t.splice(m,t[m+A.R[0]]+2)"}},
	} {
		for _, text := range c.accept {
			if c.re.FindString(text) != text {
				t.Fatalf("regexp %q does not accept all of %q", c.re.String(), text)
			}
			if !strings.Contains(text, c.anchor) {
				t.Fatalf("shape %q lacks its anchor %q", text, c.anchor)
			}
			if !liveShapeNear("pad;"+text+";pad", c.anchor, c.re) {
				t.Fatalf("anchored scan misses %q", text)
			}
		}
		for _, text := range c.refuse {
			if c.re.MatchString(text) || liveShapeNear(text, c.anchor, c.re) {
				t.Fatalf("regexp %q accepts %q", c.re.String(), text)
			}
		}
	}
}
