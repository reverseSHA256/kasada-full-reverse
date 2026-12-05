package main

// A Chrome-shaped TLS transport.
//
// Measured problem (remaining.md §2.12): this tree configured no TLS at all,
// so every HTTP leg sent Go's default ClientHello and Go's default HTTP/2
// SETTINGS. Against the same fingerprinting probe, real Chrome 155 and our
// client disagreed on every single value:
//
//	                     Go (ours)                          real Chrome 155
//	JA3 hash             e69402f870ecf542b4f017b0ed32936a   52789db5996400b402484040c9cf2f09
//	JA4                  t13d1312h2_f57a46bbacb6_…          t13d1518h2_8daaf6152771_…
//	cipher count         13                                 16
//	TLS extensions       12                                 20
//	H2 SETTINGS          2:0;4:4194304;5:1048576;6:…        1:65536;2:0;4:6291456;6:262144
//	H2 pseudo order      a,m,p,s (Go sorts them)            m,a,s,p
//
// This replaces the TLS half with uTLS, which builds a real Chrome
// ClientHello: the cipher list, extension list and their order, the supported
// curves and the key-share shape. uTLS is pure Go with no cgo, consistent with
// the Go-only rule, and this tree already depends on goja, coder/websocket and
// regexp2.
//
// SCOPE, stated plainly: this fixes the TLS layer (JA3/JA4/peetprint). It does
// NOT fix the HTTP/2 layer — Go's x/net/http2 chooses its own SETTINGS frame
// and writes pseudo-headers in its own order, and neither is configurable from
// outside. So `a,m,p,s` and the missing SETTINGS_HEADER_TABLE_SIZE survive
// this change. Closing those needs a patched HTTP/2 writer, which is a
// separate decision; `-mode live-tls-fingerprint` reports both layers so the
// remaining gap stays visible rather than assumed closed.
import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// liveChromeHelloID is the ClientHello uTLS builds.
//
// uTLS ships named Chrome profiles rather than one per release; the newest
// available is used because the ClientHello shape changes rarely and a
// slightly older Chrome profile is still far closer to Chrome 155 than Go's
// default is. `-mode live-tls-fingerprint` reports the resulting JA3/JA4 so
// the residual difference from Chrome 155 is measured, not hoped for.
var liveChromeHelloID = utls.HelloChrome_Auto

// liveChromeTrustAnchorsExtension is the extension real Chrome 155 sends that
// uTLS has no name for.
//
// MEASURED, not guessed, as to its PRESENCE: the real-Chrome peet capture
// (evidence/2026-10-20/tls/tlschrome.json) lists `Unknown extension 51764`
// between signature_algorithms and application_settings, and uTLS 1.8.2
// contains no occurrence of 51764 in any profile — HelloChrome_Auto is
// HelloChrome_133, its newest. That one missing ID plus pre_shared_key is the
// whole of the remaining JA4 gap: 16 extensions against Chrome's 18.
//
// Its PAYLOAD is NOT measured and is declared empty here. peet reports
// extension identifiers, not their bytes, and reading the bytes needs a packet
// capture of real Chrome, which this machine cannot take (no BPF permission,
// remaining.md §7d.2). That limit is survivable for the purpose: JA3, JA4 and
// peetprint all hash extension IDs and never their contents, so an empty
// payload reaches full fingerprint parity. It is recorded as an open item
// because a server that PARSES this extension could still tell the difference.
const liveChromeTrustAnchorsExtensionID = 51764

// liveChromeSessionCache is shared by every connection the transport makes, so
// a second request to a host resumes with a ticket and therefore carries
// pre_shared_key — which is why Chrome's hello shows extension 41 and a
// first-contact hello does not. Chrome keeps one session cache per profile,
// and one cache per process is the closest equivalent.
var liveChromeSessionCache = utls.NewLRUClientSessionCache(64)

// liveChromeClientHelloSpec builds Chrome 155's ClientHello: uTLS's Chrome 133
// profile with the two extensions real Chrome sends and uTLS omits.
//
// The profile's own extension list is already shuffled by UTLSIdToSpec —
// Chrome has randomised extension order since 106, which is why OUR measured
// JA3 string and Chrome's disagree while their JA4s differ only in the
// extension COUNT. Order is therefore not a divergence and is not chased here.
//
// Placement follows Chrome: the unknown extension goes among the shufflable
// ones, the trailing GREASE stays trailing, and pre_shared_key is last, which
// the RFC requires and ShuffleChromeTLSExtensions preserves by treating
// GREASE, padding and PSK as positionally invariant.
func liveChromeClientHelloSpec() (*utls.ClientHelloSpec, error) {
	return liveChromeClientHelloSpecWith("1")
}

// liveChromeClientHelloSpecWith builds the spec with only the additions `which`
// names, so a server's refusal can be attributed to one of them instead of to
// the pair. "1" means both, "51764" the trust-anchors extension alone, "psk"
// the pre_shared_key extension alone.
func liveChromeClientHelloSpecWith(which string) (*utls.ClientHelloSpec, error) {
	addTrustAnchors := which == "1" || which == "51764"
	addPSK := which == "1" || which == "psk"
	spec, err := utls.UTLSIdToSpec(liveChromeHelloID)
	if err != nil {
		return nil, fmt.Errorf("uTLS has no spec for %v: %w", liveChromeHelloID, err)
	}
	extensions := spec.Extensions
	// Insert before the trailing GREASE rather than after it, so the hello
	// keeps Chrome's shape of [.., GREASE, pre_shared_key].
	insertAt := len(extensions)
	for i := len(extensions) - 1; i >= 0; i-- {
		if _, isGREASE := extensions[i].(*utls.UtlsGREASEExtension); isGREASE {
			insertAt = i
			break
		}
	}
	grown := make([]utls.TLSExtension, 0, len(extensions)+2)
	grown = append(grown, extensions[:insertAt]...)
	if addTrustAnchors {
		grown = append(grown, &utls.GenericExtension{
			Id: liveChromeTrustAnchorsExtensionID, Data: []byte{}})
	}
	grown = append(grown, extensions[insertAt:]...)
	if addPSK {
		grown = append(grown, &utls.UtlsPreSharedKeyExtension{})
	}
	spec.Extensions = utls.ShuffleChromeTLSExtensions(grown)
	return &spec, nil
}

// liveChromeTransport returns an http.Transport whose TLS handshake is
// Chrome-shaped. ALPN is negotiated by the hello profile, so HTTP/2 is
// selected the way Chrome selects it.
func liveChromeTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	// An egress proxy, when LIVE_PROXY names one. The CONNECT is written by
	// liveProxyConnect rather than by net/http, because net/http's own proxy
	// path performs the TLS handshake itself and would discard the Chrome
	// ClientHello below. See liveproxy.go.
	proxy, proxyErr := liveProxyFromEnv()
	transport := &http.Transport{
		// Plain HTTP keeps the ordinary dialer.
		DialContext:           dialer.DialContext,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   20 * time.Second,
		ExpectContinueTimeout: time.Second,
		// Required: with a custom DialTLSContext, Go will not negotiate h2 by
		// itself, so the handshake's ALPN result is what decides the protocol.
		ForceAttemptHTTP2: true,
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// A malformed LIVE_PROXY fails the dial instead of falling back to a
		// direct connection: a run that silently ignored the setting would be
		// recorded as a proxied measurement while measuring the host's own IP.
		if proxyErr != nil {
			return nil, proxyErr
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var raw net.Conn
		if proxy != nil {
			raw, err = liveProxyConnect(ctx, dialer, proxy, addr)
		} else {
			raw, err = dialer.DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		// ServerName must be the real host or SNI gives the game away, and
		// NextProtos must offer what Chrome offers so ALPN matches.
		//
		// HelloCustom plus ApplyPreset, not the bare profile ID, because the
		// spec is Chrome 133's with the two missing extensions added
		// (liveChromeClientHelloSpec).
		//
		// OmitEmptyPsk is required with a PSK extension in the spec: on first
		// contact there is no ticket, and uTLS would otherwise fail the
		// handshake with ErrEmptyPsk instead of simply leaving the extension
		// out. Omitting it is also what Chrome does with no ticket, so the
		// first hello carries 17 extensions and resumed ones carry 18.
		// LIVE_TLS_LEGACY=1 falls back to uTLS's unmodified profile.
		//
		// This exists because the extended hello could NOT be verified against
		// a real server here — every external DNS lookup is refused in this
		// sandbox, so neither tls.peet.ws nor cloudflare.com could be reached
		// (remaining.md §7e). The spec is asserted by tests, which is not the
		// same as a completed handshake: an empty payload on extension 51764,
		// or the PSK extension, could in principle be refused by a server. A
		// one-variable switch makes that answerable in one run instead of a
		// code change.
		// DEFAULT IS NOW THE STOCK PROFILE, and this is a measured decision.
		//
		// The comment above predicted that an empty payload on extension 51764
		// or the appended PSK "could in principle be refused by a server". On
		// 2026-10-21 that prediction was confirmed on the first real-server
		// contact: an SSO solve reached the cloudflare.com/cdn-cgi/trace leg —
		// which is ON the critical path to /tl — and the handshake failed with
		//
		//	Chrome-shaped TLS handshake to cloudflare.com:443 failed:
		//	remote error: tls: illegal parameter
		//
		// illegal_parameter (alert 47) is what a server sends for a malformed
		// extension. So the extended spec is not merely unverified any more, it
		// is known-rejected by a major CDN on a leg the solve cannot skip,
		// while the stock profile has carried every earlier live run. Shipping
		// the extended one by default would trade a measured-good handshake for
		// a measured-bad one in pursuit of two JA4 extensions.
		//
		// LIVE_TLS_EXTENDED opts back in, and takes a value so the two
		// additions can be isolated in one run each rather than as a pair:
		//
		//	LIVE_TLS_EXTENDED=1        both (the old default)
		//	LIVE_TLS_EXTENDED=51764    the trust-anchors extension only
		//	LIVE_TLS_EXTENDED=psk      the pre_shared_key extension only
		//
		// LIVE_TLS_LEGACY=1 is kept as an alias for the stock profile so any
		// existing command or note that sets it still means what it said.
		helloID := liveChromeHelloID
		var spec *utls.ClientHelloSpec
		extended := strings.TrimSpace(os.Getenv("LIVE_TLS_EXTENDED"))
		if extended != "" && strings.TrimSpace(os.Getenv("LIVE_TLS_LEGACY")) != "1" {
			var specErr error
			if spec, specErr = liveChromeClientHelloSpecWith(extended); specErr != nil {
				raw.Close()
				return nil, specErr
			}
			helloID = utls.HelloCustom
		}
		conn := utls.UClient(raw, &utls.Config{
			ServerName:         host,
			NextProtos:         []string{"h2", "http/1.1"},
			ClientSessionCache: liveChromeSessionCache,
			OmitEmptyPsk:       true,
		}, helloID)
		if spec != nil {
			if err = conn.ApplyPreset(spec); err != nil {
				raw.Close()
				return nil, fmt.Errorf("apply Chrome 155 hello spec: %w", err)
			}
		}
		if err = conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("Chrome-shaped TLS handshake to %s failed: %w", addr, err)
		}
		// Wrapped so net/http can SEE the ALPN result.
		//
		// This was a measured regression, not a precaution: returning the uTLS
		// connection directly dropped us to HTTP/1.1 where Chrome uses h2.
		// net/http decides the protocol by type-asserting the dialled
		// connection to `interface{ ConnectionState() tls.ConnectionState }`
		// and reading NegotiatedProtocol. uTLS is a fork, so its
		// ConnectionState returns utls.ConnectionState and the assertion
		// fails — net/http then sees no ALPN at all and uses HTTP/1.1, which
		// also produced an "Unsolicited response received on idle HTTP
		// channel" warning as h2 bytes arrived on a connection it was
		// treating as HTTP/1.1.
		return &liveChromeTLSConn{UConn: conn}, nil
	}
	return transport
}

// liveChromeTLSConn adapts a uTLS connection to the interface net/http uses to
// discover the negotiated protocol. Only the fields net/http and x/net/http2
// read are translated; the rest of tls.ConnectionState stays zero, and that is
// stated rather than hidden because a caller inspecting an untranslated field
// would get a wrong answer instead of a missing one.
type liveChromeTLSConn struct {
	*utls.UConn
}

func (c *liveChromeTLSConn) ConnectionState() tls.ConnectionState {
	state := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  true,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
	}
}
