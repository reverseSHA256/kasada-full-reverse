package main

import (
	"math/rand"
	"regexp"
	"testing"
)

// kasadaInlineScript must match what the regexp it replaced matched.
func TestKasadaInlineScriptMatchesRegexp(t *testing.T) {
	old := regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	parts := []string{"<script>", "</script>", "<script", "</scrip", "a", "\n", "<", ">", "x</script>"}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		doc := ""
		for n := r.Intn(8); n > 0; n-- {
			doc += parts[r.Intn(len(parts))]
		}
		m := old.FindStringSubmatch(doc)
		got, ok := kasadaInlineScript(doc)
		if ok != (m != nil) || ok && got != m[1] {
			t.Fatalf("%q: got %q %v, regexp %q", doc, got, ok, m)
		}
	}
}
