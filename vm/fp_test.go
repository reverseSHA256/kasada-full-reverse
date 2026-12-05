package vm

import "testing"

// Shape of the live j-1.2.904 /fp 429 document (evidence/2026-10-19/live-e2e/run3):
// an inline KPSDK bootstrap, the ips.js script tag whose query carries
// KP_UIDz (the ct), x-kpsdk-v and x-kpsdk-im, then two hidden iframes.
const fpDoc904 = `<html><head></head><body><script>window.KPSDK={};KPSDK.now=typeof performance!=='undefined'&&performance.now?performance.now.bind(performance):Date.now.bind(Date);KPSDK.start=KPSDK.now();window.parent.postMessage('KPSDK:MC:AAKLNlj7nmd1YW0qSZai1sA5yPtOoXa4ru0O3sOadgKhGGPoesrDsB1vMs0WV95xZm-ZO27CgLiqWxYlajVW-c5RoCA:D1gEBXBUXVxYQg:F142AkFRRE1F:ClkRBEFKW15XQgxZXA:BlkGE0pIQHhYUjZTXAY', '*');</script><script src="/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/ips.js?KP_UIDz=0hVdiIWmoX60WBUYwbcR5JXNNFrfmnVK9xVFB4OnaGNNCSlRZMcugNzBT23AHNHyat9gASxZH536NOTWUEDb7fdqPJFKYxsk4RWvHSCaJzXCzNLymMRRCMZGIVGBkpYh5OeQauzAayHOcuoL32abOoFSzOg4ju955D6I92QEfx1VljdUp4DbM6H&amp;x-kpsdk-v=j-1.2.904&amp;x-kpsdk-im=AAKLNlj7nmd1YW0qSZai1sA5yPtOoXa4ru0O3sOadgKhGGPoesrDsB1vMs0WV95xZm-ZO27CgLiqWxYlajVW-c5RoCA"></script><iframe src="javascript:;" style="display: none;"></iframe><iframe src="javascript:;" style="display: none;"></iframe></body></html>`

func TestParseFPDocumentExtractsIPSURLAndTokens(t *testing.T) {
	fp, err := ParseFPDocument(fpDoc904)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := "/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/ips.js"
	if fp.IPSPath != wantPath {
		t.Errorf("IPSPath = %q, want %q", fp.IPSPath, wantPath)
	}
	if fp.UID != "0hVdiIWmoX60WBUYwbcR5JXNNFrfmnVK9xVFB4OnaGNNCSlRZMcugNzBT23AHNHyat9gASxZH536NOTWUEDb7fdqPJFKYxsk4RWvHSCaJzXCzNLymMRRCMZGIVGBkpYh5OeQauzAayHOcuoL32abOoFSzOg4ju955D6I92QEfx1VljdUp4DbM6H" {
		t.Errorf("UID = %q", fp.UID)
	}
	if fp.Version != "j-1.2.904" {
		t.Errorf("Version = %q", fp.Version)
	}
	if fp.IM != "AAKLNlj7nmd1YW0qSZai1sA5yPtOoXa4ru0O3sOadgKhGGPoesrDsB1vMs0WV95xZm-ZO27CgLiqWxYlajVW-c5RoCA" {
		t.Errorf("IM = %q", fp.IM)
	}
	// The postMessage payload is "KPSDK:MC:" + im + four more fields.
	if len(fp.MCFields) != 5 || fp.MCFields[0] != fp.IM || fp.MCFields[1] != "D1gEBXBUXVxYQg" {
		t.Errorf("MCFields = %q", fp.MCFields)
	}
}

func TestParseFPDocumentRejectsMissingScript(t *testing.T) {
	if _, err := ParseFPDocument("<html><body>blocked</body></html>"); err == nil {
		t.Fatal("expected error for a document without the ips.js script tag")
	}
}
