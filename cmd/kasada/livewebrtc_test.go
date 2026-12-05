package main

import "testing"

// The program runs a WebRTC probe, read off the step log:
//
//	var pc = new window.RTCPeerConnection({iceServers: ...});
//	pc.onicecandidate = fn;
//	pc.createDataChannel("x");
//	pc.close();
//
// window.RTCPeerConnection was only a window-surface stub returning undefined,
// so createDataChannel threw on undefined and the field collected nothing.
//
// These tests cover only the initial states and channel defaults. The program
// also calls createOffer and setLocalDescription, as documented and measured
// in livewebrtc.go; an earlier "neither is called" claim was incorrect.
//
// Everything below was measured in Chrome 152.

func TestWebRTCInitialStatesMatchChromeBeforeAnyOffer(t *testing.T) {
	for _, c := range []struct{ field, want string }{
		{"iceGatheringState", "new"},
		{"signalingState", "stable"},
		{"iceConnectionState", "new"},
		{"connectionState", "new"},
	} {
		if got := liveRTCInitialState(c.field); got != c.want {
			t.Errorf("%s = %q, want %q (measured in Chrome 152)", c.field, got, c.want)
		}
	}
	if liveRTCInitialState("signalingStateAfterClose") != "closed" {
		t.Error("signalingState must become closed after close()")
	}
	if liveRTCInitialState("nonexistent") != "" {
		t.Error("an unmeasured state must come back empty, not invented")
	}
}

func TestWebRTCDataChannelDefaultsMatchChrome(t *testing.T) {
	channel := liveRTCDataChannelDefaults("x")
	for _, c := range []struct {
		key  string
		want any
	}{
		{"label", "x"},
		{"ordered", true},
		{"protocol", ""},
		{"negotiated", false},
		{"readyState", "connecting"},
		{"bufferedAmount", 0.0},
		{"binaryType", "arraybuffer"},
		{"reliable", true},
	} {
		got, ok := channel[c.key]
		if !ok {
			t.Errorf("data channel is missing %s", c.key)
			continue
		}
		if got != c.want {
			t.Errorf("data channel %s = %v, want %v (measured in Chrome 152)", c.key, got, c.want)
		}
	}
	// id, maxPacketLifeTime and maxRetransmits are null before negotiation.
	for _, key := range []string{"id", "maxPacketLifeTime", "maxRetransmits"} {
		got, ok := channel[key]
		if !ok {
			t.Errorf("data channel is missing %s", key)
			continue
		}
		if got != nil {
			t.Errorf("data channel %s = %v, want null before negotiation", key, got)
		}
	}
	// The label must be whatever was asked for, not hardcoded.
	if liveRTCDataChannelDefaults("probe")["label"] != "probe" {
		t.Error("the data channel label must follow the argument")
	}
}
