package vm

import "testing"

func TestPageGlobalsFromRealFPDocument(t *testing.T) {
	doc := `<!DOCTYPE html><html><head><script >bazadebezolkohpepadr="1464865414"</script>` +
		`<script type="text/javascript" src="https://x/akam/13/5750"></script>` +
		`<script>KPSDK.scriptStart=KPSDK.now();var a=1</script></head></html>`
	fp, err := ParseFPDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(fp.PageGlobals) != 1 {
		t.Fatalf("got %d page globals: %+v", len(fp.PageGlobals), fp.PageGlobals)
	}
	g := fp.PageGlobals[0]
	if g.Name != "bazadebezolkohpepadr" || g.Value != "1464865414" || g.Numeric {
		t.Fatalf("unexpected: %+v", g)
	}
}
