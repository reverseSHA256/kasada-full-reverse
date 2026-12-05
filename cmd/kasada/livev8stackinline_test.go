package main

import (
	"os"
	"strings"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// An inline delivery (sso) puts the challenge in the /fp document's <script>
// text after a bootstrap prefix, and ParseFPDocument returns only the part from
// KPSDK.scriptStart on. V8 numbers stack columns from the start of the whole
// script element, so the dropped prefix still counts: installLiveV8Stack takes
// it as columnBase. Real Chrome on sso reports 566659 where the stripped source
// alone gives 566303, a difference of exactly len(BootstrapSource) = 356
// (remaining.md §11.81).
func TestInlineFPBootstrapIsTheV8ColumnBase(t *testing.T) {
	const doc = "../../evidence/2026-10-25/chrome-replay-input/fp.body"
	raw, err := os.ReadFile(doc)
	if err != nil {
		t.Skipf("capture not present: %v", err)
	}
	fp, err := vm.ParseFPDocument(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if fp.InlineSource == "" {
		t.Fatal("sso capture should carry an inline challenge")
	}
	if fp.IPSSrc != "" {
		t.Fatalf("inline capture should have no ips.js src, got %q", fp.IPSSrc)
	}
	if got := liveUTF16Len(fp.BootstrapSource); got != 356 {
		t.Fatalf("bootstrap prefix = %d UTF-16 units, want 356", got)
	}
	// The prefix is what separates our column from the one Chrome reported.
	site, err := liveV8StackSiteFor(fp.InlineSource, "u")
	if err != nil {
		t.Fatal(err)
	}
	if site.nCol != 566303 {
		t.Fatalf("stripped-source nCol = %d, want 566303", site.nCol)
	}
	if site.nCol+liveUTF16Len(fp.BootstrapSource) != 566659 {
		t.Fatalf("nCol+base = %d, want Chrome's 566659", site.nCol+liveUTF16Len(fp.BootstrapSource))
	}
}

// A separate ips.js delivery (twitch) has no stripped prefix, so the base is 0
// and that path is unchanged.
func TestSeparateIPSDeliveryHasNoColumnBase(t *testing.T) {
	const doc = "../../evidence/2026-10-28/vm-opt-proxyless/fp.body"
	raw, err := os.ReadFile(doc)
	if err != nil {
		t.Skipf("capture not present: %v", err)
	}
	fp, err := vm.ParseFPDocument(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fp.IPSSrc, "ips.js") {
		t.Fatalf("expected an ips.js src, got %q", fp.IPSSrc)
	}
	if got := liveUTF16Len(fp.BootstrapSource); got != 0 {
		t.Fatalf("separate-script delivery column base = %d, want 0", got)
	}
}
