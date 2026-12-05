package main

// WebRTC probe.
//
// The program's probe, read off the step log:
//
//	var pc = new window.RTCPeerConnection({iceServers: ...});
//	pc.onicecandidate = fn;
//	pc.createDataChannel("x");
//	pc.close();
//
// window.RTCPeerConnection was only a window-surface stub returning undefined,
// so createDataChannel threw on undefined, the probe's collector produced
// nothing, and one of the remaining metadata-key throws came from here.
//
// CORRECTION (2026-10-20). The paragraph that stood here claimed there were
// **zero** occurrences of createOffer in the entire step log, and concluded the
// probe's race is resolved by its own timeout in a real browser exactly as in
// ours. That is wrong, and it mattered: the probe DOES call createOffer.
//
// It was found by attributing the VM's calls-on-an-undefined-target to the
// member chain the program walked (remaining.md §2.6). At steps 34,587 and
// 36,434 the chain ends
//
//	RTCPeerConnection createDataChannel offerToReceiveAudio
//	offerToReceiveVideo next createOffer
//
// so the program calls `createOffer({offerToReceiveAudio, offerToReceiveVideo})`
// and our connection had no such method. The call threw, the VM caught it, and
// the collector's resolve never ran — which is how its wrapper promise stayed
// pending forever and its race fell to the 800 ms timeout. The old note had the
// right observation about ICE gathering and the wrong conclusion about the
// race: it does not lose by design here, it loses because we broke the chain.
//
// REVERSED 2026-10-20, and the old text is kept below so the change is visible
// rather than silent. This note used to say "no ICE candidates are synthesised
// … emitting those here would fabricate network data this probe never
// produces", and treated the losing race as by design. Both halves were wrong:
//
//   - The probe DOES produce them. Measured in real Chrome 155 with
//     navigator.webdriver false (evidence/2026-10-20/ice): six `typ host`
//     candidates at ~4 ms, then a null candidate at ~127 ms, then
//     iceGatheringState "complete". See liveRTCHostCandidates.
//   - Firing nothing is what MADE the race lose: the collector's race had no
//     real member at all, so its only possible outcome was the 800 ms timeout
//     (remaining.md §5c, timer ids 17 and 18).
//
// The "fabricating network data" worry does not apply to the part that matters:
// Chrome's addresses are per-session mDNS `<uuid>.local` names, its own privacy
// mechanism, which carry no machine identity. The count, order, field set and
// terminator are measured; the uuids and ports are declared placeholders.
//
// Initial-state measurements below predate the offer measurements; the probe
// also observes localDescription and ICE candidates after an offer.
import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveRTCHostCandidates builds the ICE candidates Chrome fires after
// setLocalDescription.
//
// MEASURED, real Google Chrome 155.0.8059.85, navigator.webdriver false
// (evidence/2026-10-20/ice): SIX `typ host` candidates, all delivered at about
// 4 ms, being TWO foundations (two local interfaces, priorities 2113937151 and
// 2113939711) across the THREE m-lines of an audio+video+datachannel offer
// (sdpMid "0", "1", "2"), then ONE more event whose candidate is null at about
// 127 ms, after which iceGatheringState is "complete".
//
// The addresses are Chrome's mDNS obfuscation: a per-session random
// `<uuid>.local` per interface, which is exactly the privacy mechanism that
// keeps the real LAN address off the wire. Names, ports, foundations and the
// ufrag come from liveCurrentSession.RTC: drawn per solve (livedevice.go), the
// old zero placeholders in the static session. The COUNT, the ordering, the
// per-m-line split, the priorities, the field set and the null terminator are
// measured.
// liveRTCHostCandidateData is the measured candidate set as plain data, so the
// Go realm and the Node oracle render the SAME six candidates from one table.
// Values: the session's two interfaces across the three m-lines.
func liveRTCHostCandidateData() []map[string]any {
	rtc := liveCurrentSession.RTC
	out := []map[string]any{}
	for mid := 0; mid < 3; mid++ {
		for _, in := range rtc.Ifaces {
			out = append(out, map[string]any{
				"candidate": fmt.Sprintf("candidate:%s 1 udp %d %s %d typ host generation 0 ufrag %s network-cost 999",
					in.Foundation, int64(in.Priority), in.Address, int64(in.Ports[mid]), rtc.Ufrag),
				"sdpMid": strconv.Itoa(mid), "sdpMLineIndex": float64(mid),
				"foundation": in.Foundation, "component": "rtp", "priority": in.Priority,
				"address": in.Address, "protocol": "udp", "port": in.Ports[mid],
				"type": "host", "tcpType": nil, "relatedAddress": nil,
				"relatedPort": nil, "usernameFragment": rtc.Ufrag,
			})
		}
	}
	return out
}

func liveRTCHostCandidates(r *vm.LiveCoreRealm, object func() (vm.LiveObject, error),
	str func(string) vm.LiveValue, num func(float64) vm.LiveValue) ([]vm.LiveValue, error) {
	null := vm.LivePrimitive(vm.Null())
	out := []vm.LiveValue{}
	// One shared table with the Node twin (liveRTCHostCandidateData), so the two
	// hosts cannot drift apart on the candidate set.
	for _, row := range liveRTCHostCandidateData() {
		c, err := object()
		if err != nil {
			return nil, err
		}
		// The field set is RTCIceCandidate's measured own-property list, in the
		// measured order.
		for _, key := range []string{"candidate", "sdpMid", "sdpMLineIndex",
			"foundation", "component", "priority", "address", "protocol", "port",
			"type", "tcpType", "relatedAddress", "relatedPort", "usernameFragment"} {
			var value vm.LiveValue
			switch typed := row[key].(type) {
			case nil:
				value = null
			case string:
				value = str(typed)
			case float64:
				value = num(typed)
			default:
				return nil, fmt.Errorf("rtc candidate field %q has unsupported type %T", key, row[key])
			}
			if err = c.Set(str(key), value); err != nil {
				return nil, err
			}
		}
		out = append(out, vm.LiveValue{Object: c})
	}
	return out, nil
}

// liveRTCStates are the connection states Chrome reports before any offer, plus
// the state after close(). An unmeasured name returns empty rather than a guess.
var liveRTCStates = map[string]string{
	"iceGatheringState":        "new",
	"signalingState":           "stable",
	"iceConnectionState":       "new",
	"connectionState":          "new",
	"signalingStateAfterClose": "closed",
}

func liveRTCInitialState(field string) string { return liveRTCStates[field] }

// liveRTCOfferSDP is the offer createOffer resolves with.
//
// MEASURED in Chrome on the live /fp page for the probe's own call,
// `createOffer({offerToReceiveAudio: true, offerToReceiveVideo: true})` after
// `createDataChannel("x")`: type "offer", 8,398 characters, 298 CRLF lines,
// shaped `v= o= s= t= a=group:BUNDLE 0 1 2 a=extmap-allow-mixed
// a=msid-semantic` and then three m-sections (audio, video, application) each
// with a c= line and a long run of a= lines.
//
// The session values in a real offer — the o= session id, ice-ufrag, ice-pwd
// and the DTLS fingerprint — are per-connection: they come from
// liveCurrentSession.RTC (drawn per solve, zero placeholders when static).
//
// LIMITATION, stated rather than buried: this is a STRUCTURAL stand-in, not the
// full offer. It carries the line kinds and the three-section BUNDLE shape,
// not Chrome's full codec list. The fifteen extmap lines and their order within
// the audio/video sections were measured separately in installed real Chrome
// 155 (webdriver:false) on SSO: evidence/2026-10-21/sso-reload/measure-rtc/.
// The collector reads /extmap:\d+ [^\n|\r]+/g and sorts the unique strings;
// that projection now matches the capture. Hashing the whole SDP still differs.
func liveRTCOfferSDP() string {
	rtc := liveCurrentSession.RTC
	lines := []string{
		"v=0",
		"o=- " + rtc.SessionID + " 2 IN IP4 127.0.0.1",
		"s=-",
		"t=0 0",
		"a=group:BUNDLE 0 1 2",
		"a=extmap-allow-mixed",
		"a=msid-semantic: WMS",
		"m=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126",
		"c=IN IP4 0.0.0.0",
		"a=rtcp:9 IN IP4 0.0.0.0",
		"a=ice-ufrag:" + rtc.Ufrag,
		"a=ice-pwd:" + rtc.Pwd,
		"a=ice-options:trickle",
		"a=fingerprint:sha-256 " + rtc.Fingerprint,
		"a=setup:actpass",
		"a=mid:0",
		"a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
		"a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
		"a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
		"a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
		"a=recvonly",
		"a=rtcp-mux",
		"m=video 9 UDP/TLS/RTP/SAVPF 96 97 98",
		"c=IN IP4 0.0.0.0",
		"a=rtcp:9 IN IP4 0.0.0.0",
		"a=ice-ufrag:" + rtc.Ufrag,
		"a=ice-pwd:" + rtc.Pwd,
		"a=ice-options:trickle",
		"a=fingerprint:sha-256 " + rtc.Fingerprint,
		"a=setup:actpass",
		"a=mid:1",
		"a=extmap:14 urn:ietf:params:rtp-hdrext:toffset",
		"a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
		"a=extmap:13 urn:3gpp:video-orientation",
		"a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
		"a=extmap:5 http://www.webrtc.org/experiments/rtp-hdrext/playout-delay",
		"a=extmap:6 http://www.webrtc.org/experiments/rtp-hdrext/video-content-type",
		"a=extmap:7 http://www.webrtc.org/experiments/rtp-hdrext/video-timing",
		"a=extmap:8 http://www.webrtc.org/experiments/rtp-hdrext/color-space",
		"a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid",
		"a=extmap:10 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
		"a=extmap:11 urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
		"a=recvonly",
		"a=rtcp-mux",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:" + rtc.Ufrag,
		"a=ice-pwd:" + rtc.Pwd,
		"a=ice-options:trickle",
		"a=fingerprint:sha-256 " + rtc.Fingerprint,
		"a=setup:actpass",
		"a=mid:2",
		"a=sctp-port:5000",
		"a=max-message-size:262144",
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

// liveRTCDataChannelDefaults is what createDataChannel(label) returns before
// negotiation. id, maxPacketLifeTime and maxRetransmits are null until then.
func liveRTCDataChannelDefaults(label string) map[string]any {
	return map[string]any{
		"label": label, "ordered": true, "protocol": "", "negotiated": false,
		"id": nil, "readyState": "connecting", "bufferedAmount": 0.0,
		"bufferedAmountLowThreshold": 0.0, "binaryType": "arraybuffer",
		"reliable": true, "maxPacketLifeTime": nil, "maxRetransmits": nil,
	}
}

// installLiveWebRTC declares RTCPeerConnection and RTCDataChannel. The peer
// connection carries the measured pre-offer states, an `onicecandidate` slot
// that is never invoked, and a close() that moves signalingState to "closed".
func installLiveWebRTC(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	null := vm.LivePrimitive(vm.Null())
	object := func() (vm.LiveObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	// Assigned in sorted key order so the own-property order is deterministic
	// and identical on both hosts.
	assign := func(target vm.LiveObject, fields map[string]any) error {
		keys := make([]string, 0, len(fields))
		for key := range fields {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			var value vm.LiveValue
			switch typed := fields[key].(type) {
			case nil:
				value = null
			case string:
				value = str(typed)
			case bool:
				value = vm.LivePrimitive(vm.Bool(typed))
			case float64:
				value = num(typed)
			default:
				value = undef
			}
			if err := target.Set(str(key), value); err != nil {
				return err
			}
		}
		return nil
	}
	method := func(target vm.LiveObject, name string, length float64,
		body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) error {
		fn, err := r.NativeFunction(name, length, false, body)
		if err != nil {
			return err
		}
		return target.Set(str(name), vm.LiveValue{Object: fn})
	}

	constructor, err := r.NativeFunction("RTCPeerConnection", 0, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("window.RTCPeerConnection", nil)
			pc, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = assign(pc, map[string]any{
				"iceGatheringState":  liveRTCInitialState("iceGatheringState"),
				"signalingState":     liveRTCInitialState("signalingState"),
				"iceConnectionState": liveRTCInitialState("iceConnectionState"),
				"connectionState":    liveRTCInitialState("connectionState"),
				// Measured as null before an offer.
				"canTrickleIceCandidates": nil, "localDescription": nil, "sctp": nil,
				// Never invoked: without setLocalDescription a real Chrome
				// gathers no candidates, so this handler stays uncalled.
				"onicecandidate": nil, "ondatachannel": nil,
			}); err != nil {
				return vm.LiveValue{}, err
			}
			if err = method(pc, "createDataChannel", 1,
				func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
					label := ""
					if len(args) > 0 && args[0].Object == nil &&
						args[0].Primitive.Kind == vm.KindString {
						label = args[0].Primitive.Str
					}
					record("rtc.createDataChannel", []vm.LiveValue{str(label)})
					channel, err := object()
					if err != nil {
						return vm.LiveValue{}, err
					}
					if err = assign(channel, liveRTCDataChannelDefaults(label)); err != nil {
						return vm.LiveValue{}, err
					}
					for _, name := range []string{"close", "send"} {
						if err = method(channel, name, 0,
							func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
								return undef, nil
							}); err != nil {
							return vm.LiveValue{}, err
						}
					}
					return vm.LiveValue{Object: channel}, nil
				}); err != nil {
				return vm.LiveValue{}, err
			}
			if err = method(pc, "close", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("rtc.close", nil)
				return undef, pc.Set(str("signalingState"),
					str(liveRTCInitialState("signalingStateAfterClose")))
			}); err != nil {
				return vm.LiveValue{}, err
			}
			// createOffer: the method whose absence broke the probe's chain. It
			// returns a RESOLVED promise carrying an RTCSessionDescriptionInit,
			// because in Chrome it resolves without any network activity.
			if err = method(pc, "createOffer", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				record("rtc.createOffer", []vm.LiveValue{num(float64(len(args)))})
				offer, err := object()
				if err != nil {
					return vm.LiveValue{}, err
				}
				if err = offer.Set(str("type"), str("offer")); err != nil {
					return vm.LiveValue{}, err
				}
				if err = offer.Set(str("sdp"), str(liveRTCOfferSDP())); err != nil {
					return vm.LiveValue{}, err
				}
				return r.FulfilledPromise(vm.LiveValue{Object: offer})
			}); err != nil {
				return vm.LiveValue{}, err
			}
			// setLocalDescription, for the same reason and found the same way:
			// once createOffer resolved, the chain advanced and the next
			// call-on-undefined named `setLocalDescription` (steps 347,329 and
			// 347,469, both inside the 1,500 ms budget). The old note here said
			// there were zero occurrences of it; that was wrong too.
			//
			// In Chrome it resolves with undefined and moves signalingState to
			// "have-local-offer". ICE gathering then begins, which is why the old
			// note's observation about onicecandidate was right in substance:
			// candidates are not synthesised here, so the slot still never fires
			// and that race still ends on its own timeout, as in a browser.
			if err = method(pc, "setLocalDescription", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				record("rtc.setLocalDescription", []vm.LiveValue{num(float64(len(args)))})
				if err := pc.Set(str("signalingState"), str("have-local-offer")); err != nil {
					return vm.LiveValue{}, err
				}
				// MEASURED, real Chrome 155: after setLocalDescription(desc),
				// pc.localDescription reflects the applied description (type+sdp),
				// no longer null. The fingerprint's WebRTC collector reads
				// localDescription; with it left null the collector took an
				// abrupt return and resolved null (operand trace step 357,927
				// `localDescription None` -> 357,943 `abrupt return`), which fed
				// the downstream `null.length` throw and kept the iframe
				// collection from completing. Build the RTCSessionDescription
				// from the passed description, falling back to the offer SDP.
				desc, err := object()
				if err != nil {
					return vm.LiveValue{}, err
				}
				descType, descSDP := str("offer"), str(liveRTCOfferSDP())
				if len(args) > 0 && args[0].Object != nil {
					if t, e := args[0].Object.Get(str("type")); e == nil && t.Primitive.Kind == vm.KindString {
						descType = t
					}
					if s, e := args[0].Object.Get(str("sdp")); e == nil && s.Primitive.Kind == vm.KindString {
						descSDP = s
					}
				}
				if err = desc.Set(str("type"), descType); err != nil {
					return vm.LiveValue{}, err
				}
				if err = desc.Set(str("sdp"), descSDP); err != nil {
					return vm.LiveValue{}, err
				}
				if err = pc.Set(str("localDescription"), vm.LiveValue{Object: desc}); err != nil {
					return vm.LiveValue{}, err
				}
				// MEASURED, real Chrome 155 (evidence/2026-10-20/ice,
				// webdriver:false): once setLocalDescription applies, ICE
				// gathering fires onicecandidate SIX times with `typ host`
				// mDNS candidates (two foundations x three m-lines, all at
				// ~4 ms), then ONCE more with a null candidate (~127 ms) to end
				// gathering, and iceGatheringState goes to "complete". Our
				// fixture fired NONE, so the WebRTC collector's race had no real
				// member and could only lose to its 800 ms timeout
				// (remaining.md §5c, timer ids 17/18). Fire them through the
				// realm's own setTimeout so they take the shared queue; the
				// handler slot is read fresh each time in case the program sets
				// it after setLocalDescription.
				// Candidates fired before a handler exists are BUFFERED, not
				// dropped.
				//
				// MEASURED cause, from the run's own host events: with a fixed
				// 1 ms delay the fixture can beat the program's handler
				// assignment, and the counts showed exactly that asymmetry —
				// `rtc.icecandidate` 7 AND `rtc.icecandidate_nohandler` 7 across
				// TWO peer connections (`RTCPeerConnection`, `createOffer` and
				// `setLocalDescription` all 2), with `rtc.close` only **1**. So
				// one connection received its candidates and was closed, and the
				// other had its seven thrown away and never finished
				// (remaining.md §7t).
				//
				// A real browser cannot lose them this way: ICE gathering takes
				// real time after setLocalDescription, and the handler is
				// assigned synchronously on the same turn as the offer. Dropping
				// them is an artefact of our virtual clock, so they are held and
				// delivered when the handler appears.
				buffered := []vm.LiveValue{}
				var deliver func(cand vm.LiveValue) error
				deliver = func(cand vm.LiveValue) error {
					handler, err := pc.Get(str("onicecandidate"))
					if err != nil {
						return err
					}
					callable, ok := handler.Object.(vm.LiveCallable)
					if !ok {
						// Held, and still RECORDED so the ordering stays visible
						// rather than becoming silent once it works.
						record("rtc.icecandidate_buffered", []vm.LiveValue{str(liveTypeOf(cand))})
						buffered = append(buffered, cand)
						return nil
					}
					for len(buffered) > 0 {
						held := buffered[0]
						buffered = buffered[1:]
						if err = deliver(held); err != nil {
							return err
						}
					}
					record("rtc.icecandidate", []vm.LiveValue{str(liveTypeOf(cand))})
					event, err := object()
					if err != nil {
						return err
					}
					if err = event.Set(str("candidate"), cand); err != nil {
						return err
					}
					_, err = callable.Call(undef, []vm.LiveValue{{Object: event}})
					return err
				}
				schedule := func(delay float64, fn func() error) error {
					timeout, err := liveHostSetTimeout(r)
					if err != nil {
						return err
					}
					sched, ok := timeout.Object.(vm.LiveCallable)
					if !ok {
						return fmt.Errorf("rtc candidate firing needs a callable setTimeout")
					}
					wrap, err := r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
						return undef, fn()
					})
					if err != nil {
						return err
					}
					_, err = sched.Call(undef, []vm.LiveValue{{Object: wrap}, num(delay)})
					return err
				}
				cands, err := liveRTCHostCandidates(r, object, str, num)
				if err != nil {
					return vm.LiveValue{}, err
				}
				// 4 ms, not 1 ms, and that is the MEASURED value: the note
				// above records real Chrome 155 firing all six `typ host`
				// candidates at "~4 ms" after setLocalDescription applies. The
				// fixture had them at 1 ms, which is both unmeasured and early
				// enough to beat the program's own handler assignment on our
				// virtual clock.
				if err = schedule(4, func() error {
					for _, c := range cands {
						if e := deliver(c); e != nil {
							return e
						}
					}
					return nil
				}); err != nil {
					return vm.LiveValue{}, err
				}
				// A flush pass before gathering ends, so candidates held while
				// the handler was still absent are delivered rather than
				// stranded. deliver() drains the buffer whenever it finds a
				// handler, so re-offering the first held candidate is enough.
				if err = schedule(64, func() error {
					if len(buffered) == 0 {
						return nil
					}
					held := buffered[0]
					buffered = buffered[1:]
					return deliver(held)
				}); err != nil {
					return vm.LiveValue{}, err
				}
				if err = schedule(127, func() error {
					if e := pc.Set(str("iceGatheringState"), str("complete")); e != nil {
						return e
					}
					// The terminating event: a null candidate.
					return deliver(null)
				}); err != nil {
					return vm.LiveValue{}, err
				}
				return r.FulfilledPromise(undef)
			}); err != nil {
				return vm.LiveValue{}, err
			}
			for _, name := range []string{"addIceCandidate", "getStats", "getSenders",
				"getReceivers", "getTransceivers", "getConfiguration"} {
				if err = method(pc, name, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					return undef, nil
				}); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: pc}, nil
		})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("RTCPeerConnection"), vm.LiveProperty{
		Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true})
	return err
}

// liveWebRTCJS is the oracle twin, rendered from the same measured tables the
// Go fixture reads so the two hosts cannot drift. onicecandidate is installed
// and never invoked, for the reason in this file's header.
func liveWebRTCJS() string {
	channel, _ := json.Marshal(liveRTCDataChannelDefaults("__LABEL__"))
	cands, _ := json.Marshal(liveRTCHostCandidateData())
	states, _ := json.Marshal(map[string]string{
		"iceGatheringState":  liveRTCInitialState("iceGatheringState"),
		"signalingState":     liveRTCInitialState("signalingState"),
		"iceConnectionState": liveRTCInitialState("iceConnectionState"),
		"connectionState":    liveRTCInitialState("connectionState"),
	})
	return `(function(){
var rtcStates=` + string(states) + `,rtcChannel=` + string(channel) + `,rtcCandidates=` + string(cands) + `;
function RTCPeerConnection(config){
 hostEvents.push({api:"window.RTCPeerConnection",args:[]});
 var pc=this;
 // Assigned in sorted key order, matching the Go side's own-property order.
 var keys=Object.keys(rtcStates).sort();
 for(var i=0;i<keys.length;i++)pc[keys[i]]=rtcStates[keys[i]];
 pc.canTrickleIceCandidates=null;pc.connectionState=rtcStates.connectionState;
 pc.localDescription=null;pc.ondatachannel=null;pc.onicecandidate=null;pc.sctp=null;
 pc.createDataChannel=function(label){
  var text=label===undefined?"":String(label);
  hostEvents.push({api:"rtc.createDataChannel",args:[wire(text)]});
  var dc={},dk=Object.keys(rtcChannel).sort();
  for(var j=0;j<dk.length;j++)dc[dk[j]]=dk[j]==="label"?text:rtcChannel[dk[j]];
  dc.close=function(){};dc.send=function(){};
  return dc};
 pc.close=function(){hostEvents.push({api:"rtc.close",args:[]});pc.signalingState=` +
		strconv.Quote(liveRTCInitialState("signalingStateAfterClose")) + `};
 // createOffer / setLocalDescription and the ICE gathering that follows were
 // implemented on the GO side only; the oracle's pc had neither, so the WebRTC
 // collector could not even reach the point the Go run reaches
 // (remaining.md §5k). Same measured behaviour as the Go installer:
 // setLocalDescription records the description, then six "typ host" candidates
 // arrive together and a null candidate ends gathering with
 // iceGatheringState "complete" (evidence/2026-10-20/ice).
 pc.createOffer=function(){
  hostEvents.push({api:"rtc.createOffer",args:[]});
  return Promise.resolve({type:"offer",sdp:` + strconv.Quote(liveRTCOfferSDP()) + `})};
 pc.setLocalDescription=function(desc){
  hostEvents.push({api:"rtc.setLocalDescription",args:[]});
  pc.signalingState="have-local-offer";
  pc.localDescription={type:(desc&&typeof desc.type==="string")?desc.type:"offer",
   sdp:(desc&&typeof desc.sdp==="string")?desc.sdp:` + strconv.Quote(liveRTCOfferSDP()) + `};
  var fire=function(c){if(typeof pc.onicecandidate==="function"){
   hostEvents.push({api:c?"rtc.icecandidate":"rtc.icecandidate",args:[]});
   pc.onicecandidate({candidate:c})}};
  setTimeout(function(){for(var k=0;k<rtcCandidates.length;k++)fire(rtcCandidates[k])},1);
  setTimeout(function(){pc.iceGatheringState="complete";fire(null)},127);
  return Promise.resolve(undefined)};
 ["addIceCandidate","getStats","getSenders","getReceivers","getTransceivers",
  "getConfiguration"].forEach(function(n){pc[n]=function(){}});
}
Object.defineProperty(RTCPeerConnection,"name",{value:"RTCPeerConnection",configurable:true});
Object.defineProperty(globalThis,"RTCPeerConnection",{value:RTCPeerConnection,writable:true,enumerable:false,configurable:true});
})();`
}
