package main

// Prototypes for the host constructors our realm left without one.
//
// The window surface fixture gives every `function`-kind global a plain
// prototype, but these sixteen arrive through a different path and had
// `.prototype === undefined`. The /tl row diff against a real browser body
// shows the program walking these prototypes: it emits enumerations such as
// "g:adAuctionHeaders,g:body,g:cache,g:credentials,g:duplex,..." which is
// Request.prototype's getter list. Reading a key off our undefined prototype
// is what produced the sixteen
// `Cannot read properties of undefined (reading '<28 random letters>')` rows
// and the four `reading 'prototype'` rows.
//
// MEASURED in real headed Google Chrome 155.0.8059.85, navigator.webdriver
// false, on https://sso.secureserver.net
// (evidence/2026-10-21/chrome-fp429/ctorprotos2.json). Two measurements, not
// one: the first established WHICH of the thirty-three candidates actually has
// a prototype — seventeen do NOT (Proxy, setTimeout, parseInt, isNaN and the
// rest are not constructors), so undefined is CORRECT for those and they are
// deliberately absent from this table. The second recorded each member's kind,
// descriptor flags, and accessor/method name and length, so nothing here is
// guessed.
//
// Every one of the 104 prototype getters was invoked on its own prototype and
// every one threw `Illegal invocation`, which is also what the row diff shows
// the browser reporting. So the accessors installed here throw that, and the
// methods do too: these are WebIDL members that require a real instance as
// their receiver, and no instance exists.
import "github.com/reverseSHA256/kasada-full-reverse/vm"

// liveProtoMember is one own member of a host prototype.
type liveProtoMember struct {
	Name                               string
	Kind                               string // g, gs, s, m (method) or v (plain value)
	Enumerable, Configurable, Writable bool
	GetName                            string
	GetLength                          int
	SetName                            string
	SetLength                          int
	FnName                             string
	FnLength                           int
}

type liveCtorPrototype struct {
	Tag        string
	CtorLength int
	Members    []liveProtoMember
}

var liveCtorPrototypes = map[string]liveCtorPrototype{
	"AbortController": {Tag: "AbortController", CtorLength: 0, Members: []liveProtoMember{
		{Name: "signal", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get signal", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "abort", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "abort", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "AbortController", FnLength: 0},
	}},
	"AbortSignal": {Tag: "AbortSignal", CtorLength: 0, Members: []liveProtoMember{
		{Name: "aborted", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get aborted", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "reason", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get reason", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "onabort", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onabort", GetLength: 0, SetName: "set onabort", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "throwIfAborted", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "throwIfAborted", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "AbortSignal", FnLength: 0},
	}},
	"Audio": {Tag: "HTMLAudioElement", CtorLength: 0, Members: []liveProtoMember{
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "HTMLAudioElement", FnLength: 0},
	}},
	"AudioContext": {Tag: "AudioContext", CtorLength: 0, Members: []liveProtoMember{
		{Name: "baseLatency", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get baseLatency", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "outputLatency", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get outputLatency", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "onerror", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onerror", GetLength: 0, SetName: "set onerror", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "close", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "close", FnLength: 0},
		{Name: "createMediaElementSource", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createMediaElementSource", FnLength: 1},
		{Name: "createMediaStreamDestination", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createMediaStreamDestination", FnLength: 0},
		{Name: "createMediaStreamSource", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createMediaStreamSource", FnLength: 1},
		{Name: "getOutputTimestamp", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getOutputTimestamp", FnLength: 0},
		{Name: "resume", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "resume", FnLength: 0},
		{Name: "suspend", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "suspend", FnLength: 0},
		{Name: "playbackStats", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get playbackStats", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "AudioContext", FnLength: 0},
		{Name: "sinkId", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get sinkId", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "onsinkchange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onsinkchange", GetLength: 0, SetName: "set onsinkchange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "setSinkId", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setSinkId", FnLength: 1},
	}},
	"Blob": {Tag: "Blob", CtorLength: 0, Members: []liveProtoMember{
		{Name: "size", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get size", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "type", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get type", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "arrayBuffer", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "arrayBuffer", FnLength: 0},
		{Name: "slice", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "slice", FnLength: 0},
		{Name: "stream", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "stream", FnLength: 0},
		{Name: "text", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "text", FnLength: 0},
		{Name: "bytes", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "bytes", FnLength: 0},
		{Name: "textStream", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "textStream", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "Blob", FnLength: 0},
	}},
	"CompressionStream": {Tag: "CompressionStream", CtorLength: 1, Members: []liveProtoMember{
		{Name: "readable", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get readable", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "writable", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get writable", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "CompressionStream", FnLength: 1},
	}},
	"DataTransfer": {Tag: "DataTransfer", CtorLength: 0, Members: []liveProtoMember{
		{Name: "dropEffect", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get dropEffect", GetLength: 0, SetName: "set dropEffect", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "effectAllowed", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get effectAllowed", GetLength: 0, SetName: "set effectAllowed", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "items", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get items", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "types", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get types", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "files", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get files", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "clearData", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "clearData", FnLength: 0},
		{Name: "getData", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getData", FnLength: 1},
		{Name: "setData", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setData", FnLength: 2},
		{Name: "setDragImage", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setDragImage", FnLength: 3},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "DataTransfer", FnLength: 0},
	}},
	"File": {Tag: "File", CtorLength: 2, Members: []liveProtoMember{
		{Name: "name", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get name", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "lastModified", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get lastModified", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "lastModifiedDate", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get lastModifiedDate", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "webkitRelativePath", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get webkitRelativePath", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "File", FnLength: 2},
	}},
	"FontFace": {Tag: "FontFace", CtorLength: 2, Members: []liveProtoMember{
		{Name: "family", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get family", GetLength: 0, SetName: "set family", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "style", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get style", GetLength: 0, SetName: "set style", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "weight", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get weight", GetLength: 0, SetName: "set weight", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "width", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get width", GetLength: 0, SetName: "set width", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "stretch", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get stretch", GetLength: 0, SetName: "set stretch", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "unicodeRange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get unicodeRange", GetLength: 0, SetName: "set unicodeRange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "variant", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get variant", GetLength: 0, SetName: "set variant", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "featureSettings", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get featureSettings", GetLength: 0, SetName: "set featureSettings", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "display", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get display", GetLength: 0, SetName: "set display", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "ascentOverride", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get ascentOverride", GetLength: 0, SetName: "set ascentOverride", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "descentOverride", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get descentOverride", GetLength: 0, SetName: "set descentOverride", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "lineGapOverride", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get lineGapOverride", GetLength: 0, SetName: "set lineGapOverride", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "sizeAdjust", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get sizeAdjust", GetLength: 0, SetName: "set sizeAdjust", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "status", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get status", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "loaded", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get loaded", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "load", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "load", FnLength: 0},
		{Name: "variationSettings", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get variationSettings", GetLength: 0, SetName: "set variationSettings", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "FontFace", FnLength: 2},
	}},
	"Notification": {Tag: "Notification", CtorLength: 1, Members: []liveProtoMember{
		{Name: "onclick", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onclick", GetLength: 0, SetName: "set onclick", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onshow", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onshow", GetLength: 0, SetName: "set onshow", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onerror", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onerror", GetLength: 0, SetName: "set onerror", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onclose", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onclose", GetLength: 0, SetName: "set onclose", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "title", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get title", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "dir", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get dir", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "lang", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get lang", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "body", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get body", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "tag", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get tag", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "icon", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get icon", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "badge", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get badge", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "vibrate", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get vibrate", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "timestamp", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get timestamp", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "renotify", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get renotify", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "silent", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get silent", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "requireInteraction", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get requireInteraction", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "data", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get data", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "actions", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get actions", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "close", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "close", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "Notification", FnLength: 1},
	}},
	"OfflineAudioContext": {Tag: "OfflineAudioContext", CtorLength: 1, Members: []liveProtoMember{
		{Name: "oncomplete", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get oncomplete", GetLength: 0, SetName: "set oncomplete", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "length", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get length", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "resume", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "resume", FnLength: 0},
		{Name: "startRendering", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "startRendering", FnLength: 0},
		{Name: "suspend", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "suspend", FnLength: 1},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "OfflineAudioContext", FnLength: 1},
	}},
	"RTCPeerConnection": {Tag: "RTCPeerConnection", CtorLength: 0, Members: []liveProtoMember{
		{Name: "localDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get localDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "currentLocalDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get currentLocalDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "pendingLocalDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get pendingLocalDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "remoteDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get remoteDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "currentRemoteDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get currentRemoteDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "pendingRemoteDescription", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get pendingRemoteDescription", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "signalingState", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get signalingState", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "iceGatheringState", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get iceGatheringState", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "iceConnectionState", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get iceConnectionState", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "connectionState", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get connectionState", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "canTrickleIceCandidates", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get canTrickleIceCandidates", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "onnegotiationneeded", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onnegotiationneeded", GetLength: 0, SetName: "set onnegotiationneeded", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onicecandidate", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onicecandidate", GetLength: 0, SetName: "set onicecandidate", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onsignalingstatechange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onsignalingstatechange", GetLength: 0, SetName: "set onsignalingstatechange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "oniceconnectionstatechange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get oniceconnectionstatechange", GetLength: 0, SetName: "set oniceconnectionstatechange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onconnectionstatechange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onconnectionstatechange", GetLength: 0, SetName: "set onconnectionstatechange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onicegatheringstatechange", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onicegatheringstatechange", GetLength: 0, SetName: "set onicegatheringstatechange", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onicecandidateerror", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onicecandidateerror", GetLength: 0, SetName: "set onicecandidateerror", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "ontrack", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get ontrack", GetLength: 0, SetName: "set ontrack", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "sctp", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get sctp", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "ondatachannel", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get ondatachannel", GetLength: 0, SetName: "set ondatachannel", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onaddstream", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onaddstream", GetLength: 0, SetName: "set onaddstream", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "onremovestream", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onremovestream", GetLength: 0, SetName: "set onremovestream", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "addIceCandidate", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "addIceCandidate", FnLength: 0},
		{Name: "addStream", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "addStream", FnLength: 1},
		{Name: "addTrack", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "addTrack", FnLength: 1},
		{Name: "addTransceiver", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "addTransceiver", FnLength: 1},
		{Name: "close", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "close", FnLength: 0},
		{Name: "createAnswer", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createAnswer", FnLength: 0},
		{Name: "createDTMFSender", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createDTMFSender", FnLength: 1},
		{Name: "createDataChannel", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createDataChannel", FnLength: 1},
		{Name: "createOffer", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "createOffer", FnLength: 0},
		{Name: "getConfiguration", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getConfiguration", FnLength: 0},
		{Name: "getLocalStreams", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getLocalStreams", FnLength: 0},
		{Name: "getReceivers", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getReceivers", FnLength: 0},
		{Name: "getRemoteStreams", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getRemoteStreams", FnLength: 0},
		{Name: "getSenders", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getSenders", FnLength: 0},
		{Name: "getStats", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getStats", FnLength: 0},
		{Name: "getTransceivers", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "getTransceivers", FnLength: 0},
		{Name: "removeStream", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "removeStream", FnLength: 1},
		{Name: "removeTrack", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "removeTrack", FnLength: 1},
		{Name: "restartIce", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "restartIce", FnLength: 0},
		{Name: "setConfiguration", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setConfiguration", FnLength: 0},
		{Name: "setLocalDescription", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setLocalDescription", FnLength: 0},
		{Name: "setRemoteDescription", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "setRemoteDescription", FnLength: 1},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "RTCPeerConnection", FnLength: 0},
	}},
	"Response": {Tag: "Response", CtorLength: 0, Members: []liveProtoMember{
		{Name: "type", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get type", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "url", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get url", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "redirected", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get redirected", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "status", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get status", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "ok", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get ok", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "statusText", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get statusText", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "headers", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get headers", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "body", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get body", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "bodyUsed", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get bodyUsed", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "arrayBuffer", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "arrayBuffer", FnLength: 0},
		{Name: "blob", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "blob", FnLength: 0},
		{Name: "clone", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "clone", FnLength: 0},
		{Name: "formData", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "formData", FnLength: 0},
		{Name: "json", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "json", FnLength: 0},
		{Name: "text", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "text", FnLength: 0},
		{Name: "bytes", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "bytes", FnLength: 0},
		{Name: "textStream", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "textStream", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "Response", FnLength: 0},
	}},
	"Request": {Tag: "Request", CtorLength: 1, Members: []liveProtoMember{
		{Name: "adAuctionHeaders", Kind: "g", Enumerable: true, Configurable: true, GetName: "get adAuctionHeaders"},
		{Name: "body", Kind: "g", Enumerable: true, Configurable: true, GetName: "get body"},
		{Name: "cache", Kind: "g", Enumerable: true, Configurable: true, GetName: "get cache"},
		{Name: "credentials", Kind: "g", Enumerable: true, Configurable: true, GetName: "get credentials"},
		{Name: "duplex", Kind: "g", Enumerable: true, Configurable: true, GetName: "get duplex"},
		{Name: "headers", Kind: "g", Enumerable: true, Configurable: true, GetName: "get headers"},
		{Name: "integrity", Kind: "g", Enumerable: true, Configurable: true, GetName: "get integrity"},
		{Name: "keepalive", Kind: "g", Enumerable: true, Configurable: true, GetName: "get keepalive"},
		{Name: "method", Kind: "g", Enumerable: true, Configurable: true, GetName: "get method"},
		{Name: "mode", Kind: "g", Enumerable: true, Configurable: true, GetName: "get mode"},
		{Name: "priority", Kind: "g", Enumerable: true, Configurable: true, GetName: "get priority"},
		{Name: "privateToken", Kind: "g", Enumerable: true, Configurable: true, GetName: "get privateToken"},
		{Name: "redirect", Kind: "g", Enumerable: true, Configurable: true, GetName: "get redirect"},
		{Name: "referrer", Kind: "g", Enumerable: true, Configurable: true, GetName: "get referrer"},
		{Name: "referrerPolicy", Kind: "g", Enumerable: true, Configurable: true, GetName: "get referrerPolicy"},
		{Name: "signal", Kind: "g", Enumerable: true, Configurable: true, GetName: "get signal"},
		{Name: "targetAddressSpace", Kind: "g", Enumerable: true, Configurable: true, GetName: "get targetAddressSpace"},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, FnName: "Request", FnLength: 1},
	}},
	"URL": {Tag: "URL", CtorLength: 1, Members: []liveProtoMember{
		{Name: "origin", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get origin", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "protocol", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get protocol", GetLength: 0, SetName: "set protocol", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "username", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get username", GetLength: 0, SetName: "set username", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "password", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get password", GetLength: 0, SetName: "set password", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "host", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get host", GetLength: 0, SetName: "set host", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "hostname", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get hostname", GetLength: 0, SetName: "set hostname", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "port", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get port", GetLength: 0, SetName: "set port", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "pathname", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get pathname", GetLength: 0, SetName: "set pathname", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "search", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get search", GetLength: 0, SetName: "set search", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "searchParams", Kind: "g", Enumerable: true, Configurable: true, Writable: false, GetName: "get searchParams", GetLength: 0, SetName: "", SetLength: 0, FnName: "", FnLength: 0},
		{Name: "hash", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get hash", GetLength: 0, SetName: "set hash", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "href", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get href", GetLength: 0, SetName: "set href", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "toJSON", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "toJSON", FnLength: 0},
		{Name: "toString", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "toString", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "URL", FnLength: 1},
	}},
	"Worker": {Tag: "Worker", CtorLength: 1, Members: []liveProtoMember{
		{Name: "onmessage", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onmessage", GetLength: 0, SetName: "set onmessage", SetLength: 1, FnName: "", FnLength: 0},
		{Name: "postMessage", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "postMessage", FnLength: 1},
		{Name: "terminate", Kind: "m", Enumerable: true, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "terminate", FnLength: 0},
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "Worker", FnLength: 1},
		{Name: "onerror", Kind: "gs", Enumerable: true, Configurable: true, Writable: false, GetName: "get onerror", GetLength: 0, SetName: "set onerror", SetLength: 1, FnName: "", FnLength: 0},
	}},
	"fetch": {Tag: "Object", CtorLength: 1, Members: []liveProtoMember{
		{Name: "constructor", Kind: "m", Enumerable: false, Configurable: true, Writable: true, GetName: "", GetLength: 0, SetName: "", SetLength: 0, FnName: "fetch", FnLength: 1},
	}},
}

// installLiveConstructorPrototypes gives each measured constructor its
// prototype. A constructor absent from the realm, or one that already has a
// real prototype, is left alone: a declared stub must never shadow a working
// implementation.
func installLiveConstructorPrototypes(r *vm.LiveCoreRealm) (int, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	installed := 0
	for name, shape := range liveCtorPrototypes {
		value, err := r.Global.Get(str(name))
		if err != nil {
			return installed, err
		}
		if value.Object == nil {
			continue
		}
		existing, err := value.Object.Get(str("prototype"))
		if err != nil {
			return installed, err
		}
		if existing.Object != nil {
			// The existence-only window aligner creates an empty placeholder
			// prototype for constructor-shaped globals. That placeholder is the
			// reason Request.prototype's measured getter list disappeared from
			// the payload. Preserve implementations with any own member, but
			// replace an empty placeholder with the captured WebIDL shape.
			if owner, ok := existing.Object.(interface {
				OrdinaryOwnKeys() ([]vm.LiveValue, error)
			}); ok {
				keys, keyErr := owner.OrdinaryOwnKeys()
				if keyErr != nil {
					return installed, keyErr
				}
				if len(keys) != 0 {
					continue
				}
			} else {
				continue
			}
		}
		prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return installed, err
		}
		for _, member := range shape.Members {
			// `constructor` is the constructor itself, not another stub.
			if member.Name == "constructor" {
				if _, err = prototype.DefineOwnProperty(str("constructor"), vm.LiveProperty{
					Value: value, Writable: member.Writable,
					Enumerable: member.Enumerable, Configurable: member.Configurable}); err != nil {
					return installed, err
				}
				continue
			}
			illegal := func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
			}
			switch member.Kind {
			case "g", "gs", "s":
				property := vm.LiveProperty{Accessor: true,
					Enumerable: member.Enumerable, Configurable: member.Configurable}
				if member.Kind != "s" {
					getter, err := r.NativeFunction(member.GetName, float64(member.GetLength), false, illegal)
					if err != nil {
						return installed, err
					}
					property.Getter = vm.LiveValue{Object: getter}
				}
				if member.Kind != "g" {
					setter, err := r.NativeFunction(member.SetName, float64(member.SetLength), false, illegal)
					if err != nil {
						return installed, err
					}
					property.Setter = vm.LiveValue{Object: setter}
				}
				if _, err = prototype.DefineOwnProperty(str(member.Name), property); err != nil {
					return installed, err
				}
			case "m":
				method, err := r.NativeFunction(member.FnName, float64(member.FnLength), false, illegal)
				if err != nil {
					return installed, err
				}
				if _, err = prototype.DefineOwnProperty(str(member.Name), vm.LiveProperty{
					Value: vm.LiveValue{Object: method}, Writable: member.Writable,
					Enumerable: member.Enumerable, Configurable: member.Configurable}); err != nil {
					return installed, err
				}
			default:
				if _, err = prototype.DefineOwnProperty(str(member.Name), vm.LiveProperty{
					Value: vm.LivePrimitive(vm.Undefined()), Writable: member.Writable,
					Enumerable: member.Enumerable, Configurable: member.Configurable}); err != nil {
					return installed, err
				}
			}
		}
		// Symbol.toStringTag is an own, configurable member of these
		// prototypes in Chrome, which is how Object.prototype.toString reports
		// "[object Response]" for them.
		if _, err = prototype.DefineOwnProperty(vm.LiveToStringTagKey(),
			vm.LiveProperty{Value: str(shape.Tag), Configurable: true}); err != nil {
			return installed, err
		}
		// LiveObject does not expose DefineOwnProperty; the definer
		// interface does, and a constructor stub implements it.
		definer, ok := value.Object.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		})
		if !ok {
			continue
		}
		if _, err = definer.DefineOwnProperty(str("prototype"),
			vm.LiveProperty{Value: vm.LiveValue{Object: prototype}}); err != nil {
			return installed, err
		}
		installed++
	}
	return installed, nil
}
