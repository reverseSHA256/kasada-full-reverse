package main

// Declared AudioContext, OfflineAudioContext and Notification, shared byte for
// byte between the Node oracle and the Go host. The /tl envelope's `ap` field
// is the audio probe and the `ch` path reads Notification.permission; both were
// existence-only inventory stubs that threw when invoked
// ("Bind must be called on a function").
//
// Every number comes from the Chrome capture
// (evidence/2026-10-20/chrome/audio-anim-notify.json), not from invention:
// sampleRate 48000, state "running", baseLatency 0.005333333333333333,
// outputLatency 0; compressor threshold -24, knee 30, ratio 12, attack
// 0.003000000026077032, release 0.25, reduction 0, channelCount 2,
// channelCountMode "clamped-max", channelInterpretation "speakers";
// oscillator type "sine", frequency 440, detune 0; analyser fftSize 2048,
// frequencyBinCount 1024, minDecibels -100, maxDecibels -30,
// smoothingTimeConstant 0.8; Notification.permission "default" on a real https
// page (headless about:blank reports "denied"), maxActions 2.
//
// Chrome has NO webkitAudioContext, so this fixture declares none either.
// Nothing renders audio: the graph nodes carry the captured values and record
// their use. A probe that actually reads rendered samples is a boundary the
// step comparison will expose.
import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveAudioParam is a declared AudioParam: a value plus the methods the
// fingerprint path calls on one.
func liveAudioParam(value float64) domObj {
	return domObj{
		{"value", value},
		{"defaultValue", value},
		{"minValue", -3.4028234663852886e38},
		{"maxValue", 3.4028234663852886e38},
		{"automationRate", "a-rate"},
		{"setValueAtTime", domFn{Name: "setValueAtTime", Len: 2, Kind: "const"}},
		{"linearRampToValueAtTime", domFn{Name: "linearRampToValueAtTime", Len: 2, Kind: "const"}},
		{"exponentialRampToValueAtTime", domFn{Name: "exponentialRampToValueAtTime", Len: 2, Kind: "const"}},
		{"setTargetAtTime", domFn{Name: "setTargetAtTime", Len: 3, Kind: "const"}},
		{"cancelScheduledValues", domFn{Name: "cancelScheduledValues", Len: 1, Kind: "const"}},
	}
}

// liveAudioNode is the AudioNode surface every declared node shares.
//
// The defaults below are the COMMON Chrome ones, not the compressor's. This
// was a measured defect: the whole base was taken from a DynamicsCompressor
// capture, so every node reported channelCountMode "clamped-max", and that is
// the compressor's value alone. MEASURED on the live /fp page in Chrome, one
// OfflineAudioContext, every node type:
//
//	node          channelCount  channelCountMode  inputs  outputs
//	gain                     2  max                    1        1
//	oscillator               2  max                    0        1
//	analyser                 2  max                    1        1
//	biquad                   2  max                    1        1
//	bufferSource             2  max                    0        1
//	dynamicsCompressor       2  clamped-max            1        1
//	destination              1  explicit               1        0
//
// So six of the seven were wrong. `extra` is appended after the base and a
// later key wins, so each node overrides only where it differs.
//
// Also measured, and relevant to the `dpv` check, which reports "unexpected":
// assigning an INVALID enum string to channelCountMode or
// channelInterpretation does NOT throw in Chrome — the property silently keeps
// its current value ("max"/"speakers"). Setting channelCount = 0 DOES throw
// `NotSupportedError`. The string table places `dpv`, `unexpected`,
// `channelInterpretation`, `max` and `NotSupportedError` together, which is
// what pointed here.
func liveAudioNode(extra domObj) domObj {
	base := domObj{
		{"channelCount", 2.0},
		{"channelCountMode", "max"},
		{"channelInterpretation", "speakers"},
		{"numberOfInputs", 1.0},
		{"numberOfOutputs", 1.0},
		{"connect", domFn{Name: "connect", Len: 1, Kind: "const"}},
		{"disconnect", domFn{Name: "disconnect", Len: 0, Kind: "const"}},
	}
	return append(base, extra...)
}

// liveAudioLiveChannels is AudioContext.destination.channelCount of a LIVE
// context. The Mac fixture says 1 for both kinds of context; a stereo output
// device reports 2 (capture audio.json on the phone and in Edge, and their
// rows 36 / 227). An OfflineAudioContext keeps the channel count it was
// built with.
var liveAudioLiveChannels = 1.0

func liveAudioDestinationChannels(offline bool) float64 {
	if offline {
		return 1
	}
	return liveAudioLiveChannels
}

// liveAudioBaseLatency is AudioContext.baseLatency: 256 frames at 48 kHz on
// the Mac; a device sets its own (Edge on Windows: 0.01).
var liveAudioBaseLatency = 0.005333333333333333

// liveAudioContextFields is the declared context, used for both AudioContext
// and OfflineAudioContext.
func liveAudioContextFields(offline bool) domObj {
	state, latency := "running", liveAudioBaseLatency
	if offline {
		state, latency = "suspended", 0.0
	}
	// EXPERIMENT ONLY (LIVE904_AUDIO_RATE): override the measured 48000 so the
	// audio collector's contribution to the /tl body can be measured by
	// difference, the same way LIVE904_NO_CANVAS measures the canvas's.
	// Off by default; the measured value is 48000.
	var rate any = 48000.0
	if override := os.Getenv("LIVE904_AUDIO_RATE"); override != "" {
		if override == "null" {
			// The literal null case: what the collector sees when the audio
			// surface answers nothing. Used to demonstrate the null -> value
			// transition by difference.
			rate = nil
		} else if parsed, err := strconv.ParseFloat(override, 64); err == nil {
			rate = parsed
		}
	}
	fields := domObj{
		{"sampleRate", rate},
		{"state", state},
		{"currentTime", 0.0},
		{"baseLatency", latency},
		{"outputLatency", 0.0},
		// destination is the one node with channelCount 1 and mode "explicit".
		{"destination", liveAudioNode(domObj{
			{"maxChannelCount", 2.0},
			{"channelCount", liveAudioDestinationChannels(offline)},
			{"channelCountMode", "explicit"},
			{"numberOfOutputs", 0.0},
		})},
		{"listener", domObj{
			{"positionX", liveAudioParam(0)},
			{"positionY", liveAudioParam(0)},
			{"positionZ", liveAudioParam(0)},
		}},
		// The compressor is the only node whose mode is "clamped-max".
		{"createDynamicsCompressor", domFn{Name: "createDynamicsCompressor", Len: 0,
			Kind: "value", Value: liveAudioNode(domObj{
				{"channelCountMode", "clamped-max"},
				{"threshold", liveAudioParam(-24)},
				{"knee", liveAudioParam(30)},
				{"ratio", liveAudioParam(12)},
				{"attack", liveAudioParam(0.003000000026077032)},
				{"release", liveAudioParam(0.25)},
				{"reduction", 0.0},
			})}},
		// A source node has no inputs.
		{"createOscillator", domFn{Name: "createOscillator", Len: 0,
			Kind: "value", Value: liveAudioNode(domObj{
				{"numberOfInputs", 0.0},
				{"type", "sine"},
				{"frequency", liveAudioParam(440)},
				{"detune", liveAudioParam(0)},
				{"numberOfInputs", 0.0},
				{"start", domFn{Name: "start", Len: 0, Kind: "const"}},
				{"stop", domFn{Name: "stop", Len: 0, Kind: "const"}},
			})}},
		{"createAnalyser", domFn{Name: "createAnalyser", Len: 0,
			Kind: "value", Value: liveAudioNode(domObj{
				{"fftSize", 2048.0},
				{"frequencyBinCount", 1024.0},
				{"minDecibels", -100.0},
				{"maxDecibels", -30.0},
				{"smoothingTimeConstant", 0.8},
			})}},
		{"createGain", domFn{Name: "createGain", Len: 0,
			Kind: "value", Value: liveAudioNode(domObj{{"gain", liveAudioParam(1)}})}},
		{"createBuffer", domFn{Name: "createBuffer", Len: 3,
			Kind: "value", Value: domObj{
				{"sampleRate", 48000.0}, {"length", 0.0},
				{"duration", 0.0}, {"numberOfChannels", 1.0},
			}}},
		{"createBufferSource", domFn{Name: "createBufferSource", Len: 0,
			Kind: "value", Value: liveAudioNode(domObj{
				{"buffer", nil}, {"loop", false}, {"numberOfInputs", 0.0},
				{"playbackRate", liveAudioParam(1)}, {"detune", liveAudioParam(0)},
				{"start", domFn{Name: "start", Len: 0, Kind: "const"}},
				{"stop", domFn{Name: "stop", Len: 0, Kind: "const"}},
			})}},
		{"resume", domFn{Name: "resume", Len: 0, Kind: "resolve", Value: nil}},
		{"suspend", domFn{Name: "suspend", Len: 0, Kind: "resolve", Value: nil}},
		{"close", domFn{Name: "close", Len: 0, Kind: "resolve", Value: nil}},
	}
	if offline {
		fields = append(fields,
			domKV{"length", 0.0},
			domKV{"startRendering", domFn{Name: "startRendering", Len: 0, Kind: "resolve", Value: nil}})
	}
	return fields
}

// liveNotificationFields is the declared Notification constructor's statics.
func liveNotificationFields() domObj {
	permission := "default"
	if liveMobileNotificationDenied {
		permission = "denied"
	}
	return domObj{
		{"permission", permission},
		{"maxActions", 2.0},
		{"requestPermission", domFn{Name: "requestPermission", Len: 0, Kind: "resolve", Value: permission}},
	}
}

// liveAudioConstructors is the declared constructor set: name, argument length
// and the fields each instance carries.
func liveAudioConstructors() []struct {
	Name   string
	Length int
	Fields domObj
} {
	return []struct {
		Name   string
		Length int
		Fields domObj
	}{
		{"AudioContext", 0, liveAudioContextFields(false)},
		{"OfflineAudioContext", 1, liveAudioContextFields(true)},
	}
}

// bootstrapAudioFixtureJS renders the Node side from the same tables.
func bootstrapAudioFixtureJS() string {
	var b strings.Builder
	b.WriteString("(function(){\nfunction rec(api,args){hostEvents.push({api:api,args:args||[]})}\n")
	for _, ctor := range liveAudioConstructors() {
		fmt.Fprintf(&b, "function %s(){rec(%q,[]);return %s}\n"+
			"Object.defineProperty(%s,\"name\",{value:%q,configurable:true});\n"+
			"Object.defineProperty(%s,\"length\",{value:%d,configurable:true});\n"+
			"Object.defineProperty(globalThis,%q,{value:%s,writable:true,enumerable:false,configurable:true});\n",
			ctor.Name, ctor.Name, domRenderJS(ctor.Fields, ctor.Name),
			ctor.Name, ctor.Name, ctor.Name, ctor.Length, ctor.Name, ctor.Name)
	}
	// Notification: a constructor whose statics the program reads.
	fmt.Fprintf(&b, "function Notification(){rec(\"Notification\",[]);return {}}\n"+
		"Object.defineProperty(Notification,\"name\",{value:\"Notification\",configurable:true});\n")
	for _, kv := range liveNotificationFields() {
		fmt.Fprintf(&b, "Object.defineProperty(Notification,%q,{enumerable:true,configurable:true,"+
			"get:function(){rec(%q,[]);return %s}});\n",
			kv.K, "Notification."+kv.K, domRenderJS(kv.V, "Notification."+kv.K))
	}
	b.WriteString("Object.defineProperty(globalThis,\"Notification\"," +
		"{value:Notification,writable:true,enumerable:false,configurable:true});\n})();")
	return b.String()
}

// installBootstrapAudioFixture is the Go side of the same tables.
func installBootstrapAudioFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	build := domValueBuilder(r, record)
	define := func(name string, length int, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error),
		statics domObj) error {
		f, err := r.NativeFunction(name, float64(length), true, body)
		if err != nil {
			return err
		}
		for _, kv := range statics {
			api := name + "." + kv.K
			value, err := build(kv.V, api)
			if err != nil {
				return err
			}
			getter, err := r.NativeFunction("get", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record(api, nil)
				return value, nil
			})
			if err != nil {
				return err
			}
			if _, err = f.DefineOwnProperty(str(kv.K), vm.LiveProperty{Accessor: true,
				Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}); err != nil {
				return err
			}
		}
		// Chrome keeps the interface objects non-enumerable.
		_, err = r.Global.DefineOwnProperty(str(name), vm.LiveProperty{
			Value: vm.LiveValue{Object: f}, Writable: true, Configurable: true})
		return err
	}
	for _, ctor := range liveAudioConstructors() {
		name, fields := ctor.Name, ctor.Fields
		if err := define(name, ctor.Length, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record(name, nil)
			return build(fields, name)
		}, nil); err != nil {
			return err
		}
	}
	return define("Notification", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		record("Notification", nil)
		return build(domObj{}, "Notification")
	}, liveNotificationFields())
}

// liveAnimationFields is the declared Animation the Web Animations probe gets,
// with the values the Chrome capture reported: playState "running",
// currentTime 0, startTime null, playbackRate 1, id "", pending true,
// replaceState "active", a DocumentTimeline and a KeyframeEffect. Nothing
// animates; the object carries the values and records its methods.
func liveAnimationFields(t liveAnimationTiming) domObj {
	timing := domObj{
		{"duration", t.duration}, {"iterations", t.iterations}, {"delay", t.delay}, {"endDelay", t.endDelay},
		{"easing", t.easing}, {"fill", t.fill}, {"direction", t.direction},
	}
	// Web Animations: active duration = iteration duration x iterations;
	// end time = max(delay + active duration + end delay, 0). Real body rows
	// 330/388/437 read these after animate(…, {duration: 500, iterations: 2}):
	// Chrome 1000/1000/500, ours had a fixed 1.
	active := t.duration * t.iterations
	end := t.delay + active + t.endDelay
	if end < 0 {
		end = 0
	}
	// At local time 0 with no delay the effect is in its active phase:
	// progress 0 and current iteration 0 (Chrome, real body row 257); with a
	// positive delay it is "before" and both are null.
	var progress, iteration any
	if t.delay <= 0 && active > 0 {
		progress, iteration = 0.0, 0.0
	}
	computed := append(append(domObj{}, timing...),
		domKV{"activeDuration", active}, domKV{"currentIteration", iteration},
		domKV{"endTime", end}, domKV{"localTime", 0.0}, domKV{"progress", progress})
	fields := domObj{
		{"playState", "running"}, {"currentTime", 0.0}, {"startTime", nil},
		{"playbackRate", 1.0}, {"id", ""}, {"pending", true},
		{"replaceState", "active"}, {"overallProgress", nil},
		{"rangeStart", "normal"}, {"rangeEnd", "normal"},
		{"onfinish", nil}, {"oncancel", nil}, {"onremove", nil},
		{"timeline", domObj{{"currentTime", 0.0}}},
		{"effect", domObj{
			{"getTiming", domFn{Name: "getTiming", Len: 0, Kind: "value", Value: timing}},
			{"getComputedTiming", domFn{Name: "getComputedTiming", Len: 0, Kind: "value", Value: computed}},
			{"getKeyframes", domFn{Name: "getKeyframes", Len: 0, Kind: "value", Value: []any{}}},
		}},
	}
	for _, name := range []string{"cancel", "finish", "pause", "persist", "play",
		"reverse", "commitStyles", "updatePlaybackRate"} {
		fields = append(fields, domKV{name, domFn{Name: name, Len: 0, Kind: "const"}})
	}
	return fields
}

// liveBuildAnimation builds that object in the Go realm. finished and ready are
// already-fulfilled promises, which is what a zero-duration animation settles
// to; a probe that awaits a real frame is a boundary the comparison exposes.
// liveAnimationTiming is the EffectTiming the caller passed (a number is the
// duration), with the WebIDL defaults otherwise. "auto" duration is 0.
type liveAnimationTiming struct {
	duration, iterations, delay, endDelay float64
	easing, fill, direction               string
}

func liveAnimationTimingFrom(r *vm.LiveCoreRealm, options vm.LiveValue) liveAnimationTiming {
	t := liveAnimationTiming{iterations: 1, easing: "linear", fill: "auto", direction: "normal"}
	if options.Object == nil {
		if options.Primitive.Kind == vm.KindNumber {
			t.duration = options.Primitive.Num
		}
		return t
	}
	number := func(name string, into *float64) {
		if v, err := options.Object.Get(vm.LivePrimitive(vm.String(name))); err == nil && v.Object == nil && v.Primitive.Kind == vm.KindNumber {
			*into = v.Primitive.Num
		}
	}
	text := func(name string, into *string) {
		if v, err := options.Object.Get(vm.LivePrimitive(vm.String(name))); err == nil && v.Object == nil && v.Primitive.Kind == vm.KindString {
			*into = v.Primitive.Str
		}
	}
	number("duration", &t.duration)
	number("iterations", &t.iterations)
	number("delay", &t.delay)
	number("endDelay", &t.endDelay)
	text("easing", &t.easing)
	text("fill", &t.fill)
	text("direction", &t.direction)
	return t
}

func liveBuildAnimation(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), options vm.LiveValue) (vm.LiveValue, error) {
	animation, err := domValueBuilder(r, record)(liveAnimationFields(liveAnimationTimingFrom(r, options)), "animation")
	if err != nil {
		return vm.LiveValue{}, err
	}
	for _, name := range []string{"finished", "ready"} {
		settled, err := r.FulfilledPromise(animation)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = animation.Object.Set(vm.LivePrimitive(vm.String(name)), settled); err != nil {
			return vm.LiveValue{}, err
		}
	}
	return animation, nil
}
