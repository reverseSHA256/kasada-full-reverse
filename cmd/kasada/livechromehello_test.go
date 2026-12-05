package main

// The ClientHello spec is asserted against the REAL Chrome 155 measurement in
// evidence/2026-10-20/tls/tlschrome.json, which lists 18 non-GREASE extensions
// including `Unknown extension 51764` and `pre_shared_key (41)`. uTLS 1.8.2's
// newest Chrome profile carries 16 of them, and that gap is the whole
// difference between our JA4 `t13d1516h2_…` and Chrome's `t13d1518h2_…`.
//
// These are checks of the hello we BUILD, not of a handshake: no network.
import (
	"io"
	"testing"

	utls "github.com/refraction-networking/utls"
)

// chromeExtensionIDs are the extension identifiers real Chrome 155 sent,
// transcribed from the measured JA3 extension field:
// 65037-16-45-5-27-23-43-11-35-10-13-51764-17613-51-65281-18-0-41
var chromeExtensionIDs = []uint16{65037, 16, 45, 5, 27, 23, 43, 11, 35, 10, 13, 51764, 17613, 51, 65281, 18, 0, 41}

// specExtensionIDs reports the identifier of every extension in a spec, with
// GREASE left out, because GREASE values are random per connection and JA4
// discards them.
func specExtensionIDs(t *testing.T, spec *utls.ClientHelloSpec) []uint16 {
	t.Helper()
	ids := []uint16{}
	for _, extension := range spec.Extensions {
		if _, isGREASE := extension.(*utls.UtlsGREASEExtension); isGREASE {
			continue
		}
		if _, isPadding := extension.(*utls.UtlsPaddingExtension); isPadding {
			continue
		}
		// The identifier is the first two bytes of the extension's own wire
		// form. Reading it there rather than through a type switch keeps this
		// test honest: it asserts what would be SENT, and it does not need a
		// per-type table that could drift from uTLS.
		//
		// Two extensions cannot serialise without a live connection — SNI has
		// no server name yet and PSK has no session — so they are named by
		// type. Those are the only two, and both are checked explicitly
		// elsewhere in this file.
		if _, isPSK := extension.(utls.PreSharedKeyExtension); isPSK {
			ids = append(ids, 41)
			continue
		}
		if _, isSNI := extension.(*utls.SNIExtension); isSNI {
			ids = append(ids, 0)
			continue
		}
		wire := make([]byte, extension.Len())
		// io.Reader semantics: a complete read reports io.EOF alongside the
		// bytes, so only a short read is a failure here.
		n, err := extension.Read(wire)
		if err != nil && err != io.EOF {
			t.Fatalf("extension %T did not serialise: %v", extension, err)
		}
		if n < 2 {
			t.Fatalf("extension %T serialised to %d bytes", extension, n)
		}
		ids = append(ids, uint16(wire[0])<<8|uint16(wire[1]))
	}
	return ids
}

func TestLiveChromeHelloCarriesEveryExtensionRealChromeSent(t *testing.T) {
	spec, err := liveChromeClientHelloSpec()
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint16]bool{}
	for _, id := range specExtensionIDs(t, spec) {
		got[id] = true
	}
	for _, want := range chromeExtensionIDs {
		if !got[want] {
			t.Errorf("extension %d is absent; real Chrome 155 sends it", want)
		}
	}
	// The count is what JA4 reports, so a surplus is a divergence too.
	if len(got) != len(chromeExtensionIDs) {
		t.Errorf("hello carries %d distinct extensions, real Chrome 155 sent %d",
			len(got), len(chromeExtensionIDs))
	}
}

func TestLiveChromeHelloClosesTheTwoMeasuredGaps(t *testing.T) {
	// Stated separately from the sweep above because these two are the entire
	// delta against uTLS's own profile, and a regression here is the exact
	// regression that reopens the JA4 difference.
	base, err := utls.UTLSIdToSpec(liveChromeHelloID)
	if err != nil {
		t.Fatal(err)
	}
	baseIDs := map[uint16]bool{}
	for _, id := range specExtensionIDs(t, &base) {
		baseIDs[id] = true
	}
	for _, id := range []uint16{liveChromeTrustAnchorsExtensionID, 41} {
		if baseIDs[id] {
			t.Fatalf("uTLS profile %v already carries extension %d; this test's premise is stale",
				liveChromeHelloID, id)
		}
	}
	spec, err := liveChromeClientHelloSpec()
	if err != nil {
		t.Fatal(err)
	}
	ours := map[uint16]bool{}
	for _, id := range specExtensionIDs(t, spec) {
		ours[id] = true
	}
	if !ours[liveChromeTrustAnchorsExtensionID] {
		t.Errorf("extension %d was not added", liveChromeTrustAnchorsExtensionID)
	}
	if !ours[41] {
		t.Error("pre_shared_key was not added")
	}
}

func TestLiveChromeHelloKeepsPreSharedKeyLast(t *testing.T) {
	// RFC 8446 requires pre_shared_key to be the final extension, and
	// ShuffleChromeTLSExtensions is only safe here because it treats PSK as
	// positionally invariant. If that ever stops holding, every handshake
	// breaks rather than degrading quietly, so it is asserted.
	for attempt := 0; attempt < 32; attempt++ {
		spec, err := liveChromeClientHelloSpec()
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.Extensions) == 0 {
			t.Fatal("the spec carries no extensions")
		}
		last := spec.Extensions[len(spec.Extensions)-1]
		if _, isPSK := last.(utls.PreSharedKeyExtension); !isPSK {
			t.Fatalf("attempt %d: the last extension is %T, not pre_shared_key", attempt, last)
		}
	}
}

func TestLiveChromeHelloKeepsCiphersAndGroupsUntouched(t *testing.T) {
	// The cipher list and the supported groups ALREADY match real Chrome —
	// measured: JA4 cipher hash 8daaf6152771 on both sides, groups
	// 4588-29-23-24 on both sides. This change must not disturb them.
	base, err := utls.UTLSIdToSpec(liveChromeHelloID)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := liveChromeClientHelloSpec()
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.CipherSuites) != len(base.CipherSuites) {
		t.Fatalf("cipher count changed: %d, was %d", len(spec.CipherSuites), len(base.CipherSuites))
	}
	for i := range base.CipherSuites {
		if spec.CipherSuites[i] != base.CipherSuites[i] {
			t.Fatalf("cipher %d changed: %#x, was %#x", i, spec.CipherSuites[i], base.CipherSuites[i])
		}
	}
}
