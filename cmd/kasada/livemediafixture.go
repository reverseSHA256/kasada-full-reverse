package main

// Declared media, chrome and screen-orientation fixture, shared byte for byte
// between the Node oracle and the Go host. The 904 program's own error report
// named these as the surfaces it could not read:
//
//	dpv, npf, smc -> HTMLMediaElement.prototype.canPlayType
//	ecp, crs, dpi -> window.chrome.app (getDetails, getIsInstalled,
//	                 runningState are the member names in the string table)
//	sos           -> screen.orientation.type
//	audio probes  -> new Audio(dataURI) (32 of the 94 caught throws)
//
// canPlayType answers come from the real-Chrome measurements in
// chromeCanPlayType. Missing queries remain visible in liveCanPlayTypeMisses.
import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveCanPlayTypeAnswer answers from the CHROME CAPTURE (chromeCanPlayType),
// not from a rule: the invented rule was wrong for audio/wave, video/mp2t,
// video/mpeg, audio/aac and video/mp4 with an unsupported codec. A type the
// capture does not cover answers "" and is reported, so the gap is visible
// instead of guessed at.
func liveCanPlayTypeAnswer(mime string) string {
	if answer, ok := chromeCanPlayType[mime]; ok {
		return answer
	}
	// Chrome lower-cases and trims the type before matching.
	if answer, ok := chromeCanPlayType[strings.ToLower(strings.TrimSpace(mime))]; ok {
		return answer
	}
	liveCanPlayTypeMisses[mime] = true
	return ""
}

// liveCanPlayTypeMisses records types the capture does not cover, so an
// unanswered probe shows up in the run report rather than passing silently.
var liveCanPlayTypeMisses = map[string]bool{}

// liveMediaPrototype is HTMLMediaElement.prototype once the media fixture has
// installed it. document.createElement("video"/"audio") reads it LAZILY, so
// those elements inherit the one real canPlayType instead of each getting an
// own copy with its own answers. The DOM fixture is installed before the media
// fixture, which is why this is a package-level handoff and not a parameter.
var liveMediaPrototype vm.LiveObject

// bootstrapMediaFixtureJS renders the CAPTURED canPlayType answers, so the
// oracle and the Go host answer from one table rather than from a rule.
func bootstrapMediaFixtureJS() string {
	table, _ := json.Marshal(chromeCanPlayType)
	// The audio duration table and the measured element states are rendered
	// from the same Go source the Go fixture reads, so the hosts cannot drift.
	return `(function(){
var AUDIO_DURATIONS=` + liveAudioDurationsJS() + `;
var AUDIO_READYSTATE=` + strconv.FormatFloat(liveAudioReadyStateAtMetadata, 'g', -1, 64) + `;
var AUDIO_NETWORKSTATE=` + strconv.FormatFloat(liveAudioNetworkStateAtMetadata, 'g', -1, 64) + `;
var canPlayAnswers=` + string(table) + `;
function canPlayType(type){
 var raw=String(type===undefined?"":type);
 if(Object.prototype.hasOwnProperty.call(canPlayAnswers,raw))return canPlayAnswers[raw];
 var text=raw.trim().toLowerCase();
 if(Object.prototype.hasOwnProperty.call(canPlayAnswers,text))return canPlayAnswers[text];
 return ""}
function HTMLMediaElement(){throw new TypeError("Illegal constructor")}
Object.defineProperty(HTMLMediaElement,"name",{value:"HTMLMediaElement",configurable:true});
HTMLMediaElement.prototype={};
Object.defineProperty(HTMLMediaElement.prototype,"canPlayType",{value:function canPlayType_(t){hostEvents.push({api:"media.canPlayType",args:[wire(String(t))]});return canPlayType(t)},writable:true,enumerable:true,configurable:true});
Object.defineProperty(HTMLMediaElement.prototype,"constructor",{value:HTMLMediaElement,writable:true,configurable:true});
Object.defineProperty(globalThis,"HTMLMediaElement",{value:HTMLMediaElement,writable:true,enumerable:false,configurable:true});
function Audio(src){
 hostEvents.push({api:"Audio",args:[wire(src===undefined?"":String(src).slice(0,24))]});
 hostEvents.__audioSrc=(hostEvents.__audioSrc||[]).concat([src===undefined?"":String(src)]);
 var media=Object.create(HTMLMediaElement.prototype);
 media.src=src===undefined?"":String(src);
 media.currentTime=0;media.duration=NaN;media.volume=1;media.muted=false;media.paused=true;
 // MEASURED in Chrome 152: a recognised source decodes and fires
 // durationchange then loadedmetadata, with duration set and readyState 1.
 // Only a measured source is answered; an unmeasured one fires nothing and
 // shows up as an unsettled collector instead of an invented duration.
 var dur=AUDIO_DURATIONS[media.src];
 if(dur!==undefined){media.duration=dur;media.readyState=AUDIO_READYSTATE;media.networkState=AUDIO_NETWORKSTATE;
  setTimeout(function(){hostEvents.push({api:"audio.loadedmetadata",args:[wire(dur)]});
   if(typeof media.ondurationchange==="function")media.ondurationchange({type:"durationchange",target:media});
   if(typeof media.onloadedmetadata==="function")media.onloadedmetadata({type:"loadedmetadata",target:media})},0)}
 else {hostEvents.push({api:"audio.source_unmeasured",args:[wire(media.src.length)]})}
 media.load=function load(){hostEvents.push({api:"audio.load",args:[]})};
 media.play=function play(){hostEvents.push({api:"audio.play",args:[]});return Promise.resolve(undefined)};
 media.pause=function pause(){hostEvents.push({api:"audio.pause",args:[]})};
 return media}
Object.defineProperty(Audio,"name",{value:"Audio",configurable:true});
Object.defineProperty(globalThis,"Audio",{value:Audio,writable:true,enumerable:false,configurable:true});
var app={isInstalled:false,
 getDetails:function getDetails(){hostEvents.push({api:"chrome.app.getDetails",args:[]});return null},
 getIsInstalled:function getIsInstalled(){hostEvents.push({api:"chrome.app.getIsInstalled",args:[]});return false},
 runningState:function runningState(){hostEvents.push({api:"chrome.app.runningState",args:[]});return "cannot_run"},
 InstallState:{DISABLED:"disabled",INSTALLED:"installed",NOT_INSTALLED:"not_installed"},
 RunningState:{CANNOT_RUN:"cannot_run",READY_TO_RUN:"ready_to_run",RUNNING:"running"}};
var chromeObj={app:app,
 csi:function csi(){hostEvents.push({api:"chrome.csi",args:[]});return {}},
 loadTimes:function loadTimes(){hostEvents.push({api:"chrome.loadTimes",args:[]});return {}}};
Object.defineProperty(globalThis,"chrome",{value:chromeObj,writable:true,enumerable:true,configurable:true});
})();`
}

// installBootstrapMediaFixture is the Go side of the same declared surface.
func installBootstrapMediaFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	boolean := func(b bool) vm.LiveValue { return vm.LivePrimitive(vm.Bool(b)) }
	undef := vm.LivePrimitive(vm.Undefined())
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	method := func(o *vm.LiveOrdinaryObject, name string, length float64,
		body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) error {
		f, err := r.NativeFunction(name, length, false, body)
		if err != nil {
			return err
		}
		_, err = o.DefineOwnProperty(str(name), vm.LiveProperty{Value: vm.LiveValue{Object: f},
			Writable: true, Enumerable: true, Configurable: true})
		return err
	}
	text := func(v vm.LiveValue) (string, error) {
		if !liveDefinedValue(v) {
			return "", nil
		}
		return r.Coercion.ToString(v)
	}
	// HTMLMediaElement.prototype.canPlayType
	mediaPrototype, err := object()
	if err != nil {
		return err
	}
	// Published so document.createElement("video"/"audio") can give its
	// elements this prototype instead of an own canPlayType of their own.
	// Read lazily at createElement time, because the DOM fixture is installed
	// BEFORE this one.
	liveMediaPrototype = mediaPrototype
	if err = method(mediaPrototype, "canPlayType", 1, func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		// Brand check: real Chrome throws "Illegal invocation" unless the
		// receiver is a real <video>/<audio> (no-CDP oracle,
		// evidence/2026-10-27/cpt-chrome). Kasada's smc check calls it through
		// HTMLMediaElement.prototype with a foreign receiver; ours answered,
		// which set smc v:1 and switched the SDK into error-report mode.
		branded := false
		if this.Object != nil && this.Object != vm.LiveObject(mediaPrototype) {
			if tag, e := this.Object.Get(str("tagName")); e == nil && tag.Object == nil {
				branded = tag.Primitive.Str == "VIDEO" || tag.Primitive.Str == "AUDIO"
			}
		}
		if !branded {
			return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
		}
		mime := undef
		if len(args) > 0 {
			mime = args[0]
		}
		s, err := r.Coercion.ToString(mime)
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("media.canPlayType", []vm.LiveValue{str(s)})
		return str(liveCanPlayTypeAnswer(s)), nil
	}); err != nil {
		return err
	}
	media, err := r.NativeFunction("HTMLMediaElement", 0, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
	})
	if err != nil {
		return err
	}
	if _, err = media.DefineOwnProperty(str("prototype"),
		vm.LiveProperty{Value: vm.LiveValue{Object: mediaPrototype}, Writable: true}); err != nil {
		return err
	}
	if _, err = mediaPrototype.DefineOwnProperty(str("constructor"),
		vm.LiveProperty{Value: vm.LiveValue{Object: media}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("HTMLMediaElement"),
		vm.LiveProperty{Value: vm.LiveValue{Object: media}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	// Audio: an element whose prototype is HTMLMediaElement.prototype, so
	// canPlayType is reached exactly as it is in a browser.
	audio, err := r.NativeFunction("Audio", 0, true, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		source := undef
		if len(args) > 0 {
			source = args[0]
		}
		src, err := text(source)
		if err != nil {
			return vm.LiveValue{}, err
		}
		short := src
		if len(short) > 24 {
			short = short[:24]
		}
		record("Audio", []vm.LiveValue{str(short)})
		// Keep the whole data URI: the program awaits onloadedmetadata on it, so
		// the exact source has to be measurable in a real browser.
		liveAudioSources = append(liveAudioSources, src)
		element, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: mediaPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, kv := range []struct {
			key   string
			value vm.LiveValue
		}{{"src", str(src)}, {"currentTime", num(0)}, {"duration", vm.LivePrimitive(vm.Number(math.NaN()))},
			{"volume", num(1)}, {"muted", boolean(false)}, {"paused", boolean(true)}} {
			if err = element.Set(str(kv.key), kv.value); err != nil {
				return vm.LiveValue{}, err
			}
		}
		// MEASURED in Chrome 152 (see the JS twin above): a recognised source
		// decodes and fires durationchange then loadedmetadata with duration
		// set and readyState 1. Only a measured source is answered; an
		// unmeasured one fires nothing and surfaces as an unsettled collector
		// rather than being handed an invented duration.
		if duration, known := liveAudioDuration(src); known {
			if err = element.Set(str("duration"), num(duration)); err != nil {
				return vm.LiveValue{}, err
			}
			if err = element.Set(str("readyState"), num(liveAudioReadyStateAtMetadata)); err != nil {
				return vm.LiveValue{}, err
			}
			if err = element.Set(str("networkState"), num(liveAudioNetworkStateAtMetadata)); err != nil {
				return vm.LiveValue{}, err
			}
			fire, err := r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("audio.loadedmetadata", []vm.LiveValue{num(duration)})
				for _, name := range []string{"ondurationchange", "onloadedmetadata"} {
					handler, err := element.Get(str(name))
					if err != nil {
						return vm.LiveValue{}, err
					}
					callable, ok := handler.Object.(vm.LiveCallable)
					if !ok {
						continue
					}
					event, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
					if err != nil {
						return vm.LiveValue{}, err
					}
					if err = event.Set(str("type"), str(strings.TrimPrefix(name, "on"))); err != nil {
						return vm.LiveValue{}, err
					}
					if err = event.Set(str("target"), vm.LiveValue{Object: element}); err != nil {
						return vm.LiveValue{}, err
					}
					if _, err = callable.Call(undef, []vm.LiveValue{{Object: event}}); err != nil {
						return vm.LiveValue{}, err
					}
				}
				return undef, nil
			})
			if err != nil {
				return vm.LiveValue{}, err
			}
			timer, err := liveHostSetTimeout(r)
			if err != nil {
				return vm.LiveValue{}, err
			}
			schedule, ok := timer.Object.(vm.LiveCallable)
			if !ok {
				return vm.LiveValue{}, fmt.Errorf("audio metadata needs a callable setTimeout")
			}
			if _, err = schedule.Call(undef, []vm.LiveValue{{Object: fire}, num(0)}); err != nil {
				return vm.LiveValue{}, err
			}
		} else {
			record("audio.source_unmeasured", []vm.LiveValue{num(float64(len(src)))})
		}
		for _, name := range []string{"load", "pause"} {
			api := name
			if err = method(element, api, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("audio."+api, nil)
				return undef, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = method(element, "play", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("audio.play", nil)
			return r.FulfilledPromise(undef)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: element}, nil
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("Audio"),
		vm.LiveProperty{Value: vm.LiveValue{Object: audio}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	// window.chrome
	app, err := object()
	if err != nil {
		return err
	}
	if err = app.Set(str("isInstalled"), boolean(false)); err != nil {
		return err
	}
	for _, entry := range []struct {
		name  string
		value vm.LiveValue
	}{{"getDetails", vm.LivePrimitive(vm.Null())}, {"getIsInstalled", boolean(false)},
		{"runningState", str("cannot_run")}} {
		api, result := entry.name, entry.value
		if err = method(app, api, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("chrome.app."+api, nil)
			return result, nil
		}); err != nil {
			return err
		}
	}
	for _, enum := range []struct {
		name   string
		values [][2]string
	}{
		{"InstallState", [][2]string{{"DISABLED", "disabled"}, {"INSTALLED", "installed"},
			{"NOT_INSTALLED", "not_installed"}}},
		{"RunningState", [][2]string{{"CANNOT_RUN", "cannot_run"}, {"READY_TO_RUN", "ready_to_run"},
			{"RUNNING", "running"}}},
	} {
		o, err := object()
		if err != nil {
			return err
		}
		for _, kv := range enum.values {
			if err = o.Set(str(kv[0]), str(kv[1])); err != nil {
				return err
			}
		}
		if err = app.Set(str(enum.name), vm.LiveValue{Object: o}); err != nil {
			return err
		}
	}
	chromeObject, err := object()
	if err != nil {
		return err
	}
	if err = chromeObject.Set(str("app"), vm.LiveValue{Object: app}); err != nil {
		return err
	}
	for _, name := range []string{"csi", "loadTimes"} {
		api := name
		if err = method(chromeObject, api, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("chrome."+api, nil)
			return vm.LiveValue{}, nil
		}); err != nil {
			return err
		}
	}
	if _, err = r.Global.DefineOwnProperty(str("chrome"),
		vm.LiveProperty{Value: vm.LiveValue{Object: chromeObject}, Writable: true,
			Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	// screen.orientation now lives on Screen.prototype (livebrowserproto.go),
	// which is where Chrome keeps it, so nothing is defined on the instance here.
	return nil
}

// liveAudioSources accumulates, in full, every source passed to new Audio().
// The program sets onloadedmetadata on each and awaits it, so a source the
// fixture cannot answer is a collector that never settles. Reported by the run
// so it stays an open item rather than a silent hang.
var liveAudioSources []string
