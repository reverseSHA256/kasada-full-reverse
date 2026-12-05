package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Two live /fp 429 shapes are observed, and on 2026-10-22 a THIRD appeared.
//
//   - external: a small document whose <script src=".../ips.js?…x-kpsdk-im=…">
//     carries the token, plus a postMessage('KPSDK:MC:…') handshake (twitch).
//   - inline with handshake: a large document with the challenge inlined and
//     the same postMessage (sso, every capture up to 2026-10-22 00:32).
//   - inline WITHOUT handshake: the same large inline document with no
//     postMessage and no KPSDK: token anywhere in it
//     (evidence/2026-10-22/freshjar-sso-1/fp.body, 588,620 bytes, measured).
//
// The third shape must run: refusing it means the solve stops at the document
// and never posts /tl at all. Its missing MC token is recorded, not invented.
func TestKasadaFPBootstrapVariants(t *testing.T) {
	const stub = `<script>window.KPSDK={};KPSDK.now=Date.now.bind(Date);KPSDK.start=KPSDK.now();`
	for _, c := range []struct {
		name     string
		document string
		mc       string
		usable   bool
		present  bool
	}{
		{
			name:     "inline with handshake",
			document: stub + `window.parent.postMessage('KPSDK:MC:AAK:D1g:F14','*');KPSDK.scriptStart=KPSDK.now();var x=1</script>`,
			mc:       "AAK:D1g:F14", usable: true, present: true,
		},
		{
			name:     "inline without handshake",
			document: stub + `KPSDK.scriptStart=KPSDK.now();var x=1</script>`,
			usable:   true,
		},
		{
			name:     "external script with handshake",
			document: stub + `window.parent.postMessage('KPSDK:MC:AAK:D1g','*');</script><script src="/a/b/ips.js?KP_UIDz=z&amp;x-kpsdk-im=AAK"></script>`,
			mc:       "AAK:D1g", usable: true, present: true,
		},
		{
			name:     "no inline script at all",
			document: `<script src="/a/b/ips.js?KP_UIDz=z"></script>`,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			fp, err := vm.ParseFPDocument(c.document)
			if err != nil && c.usable {
				t.Fatalf("parse: %v", err)
			}
			token, present, usable := kasadaFPBootstrap(c.document, fp)
			if usable != c.usable {
				t.Fatalf("usable = %t, want %t", usable, c.usable)
			}
			if present != c.present {
				t.Fatalf("handshake present = %t, want %t", present, c.present)
			}
			if token != c.mc {
				t.Fatalf("MC token = %q, want %q", token, c.mc)
			}
		})
	}
}
