package main

// Chrome's on-device AI constructors, measured.
//
// These were existence-only stubs, and the stub is what stopped the run. Read
// from operands (remaining.md §2.31d):
//
//	34,798  "Summarizer" in window            -> TRUE
//	34,808  window.Summarizer                 -> object (the empty stub)
//	34,809  window.Summarizer.availability    -> UNDEFINED
//	34,810  undefined.bind                    -> TypeError
//
// The program tests `in window` first, so the stub made it take a branch a
// browser without the API never takes, and then the branch found nothing to
// call. The SDK asks for availability over the language list
// ["en","fr","es","de","ru","pt","it","zh","ja","pl","xx"] -- the last one
// deliberately bogus, so a realm answering uniformly is caught by it.
//
// MEASURED in real Google Chrome 155.0.8059.85 on https://www.twitch.tv/ with
// navigator.webdriver false, via -mode live-chrome-measure. Chrome has
// Summarizer, LanguageModel, LanguageDetector and Translator and does NOT have
// Writer, Rewriter or Proofreader; answering for those would invent APIs.
import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveMeasuredAIAPI is one constructor's measured shape.
type liveMeasuredAIAPI struct {
	// OwnNames is Object.getOwnPropertyNames(<ctor>), in Chrome's order.
	OwnNames []string
	// PrototypeNames is Object.getOwnPropertyNames(<ctor>.prototype).
	PrototypeNames []string
	// Default is availability() with no descriptor. Empty means it throws, and
	// liveMeasuredAIArgumentRequired carries Chrome's wording.
	Default string
	// PerLanguage is availability({expectedInputLanguages:[lang]}) for the
	// language list the SDK asks about; Translator is keyed by its
	// targetLanguage with sourceLanguage "en".
	PerLanguage map[string]string
}

var liveMeasuredAIAPIs = map[string]liveMeasuredAIAPI{
	"Summarizer": {
		OwnNames: []string{"length", "name", "prototype", "availability", "create"},
		PrototypeNames: []string{"sharedContext", "type", "format", "length",
			"expectedInputLanguages", "expectedContextLanguages", "outputLanguage",
			"inputQuota", "destroy", "measureInputUsage", "summarize",
			"summarizeStreaming", "constructor"},
		Default: "downloadable",
		// Not uniform: five languages are downloadable and six unavailable on
		// this machine, so one blanket answer is itself a tell.
		PerLanguage: map[string]string{
			"en": "downloadable", "fr": "downloadable", "es": "downloadable",
			"de": "downloadable", "ja": "downloadable",
			"ru": "unavailable", "pt": "unavailable", "it": "unavailable",
			"zh": "unavailable", "pl": "unavailable", "xx": "unavailable",
		},
	},
	"LanguageModel": {
		OwnNames: []string{"length", "name", "prototype", "availability", "create"},
		PrototypeNames: []string{"contextUsage", "contextWindow", "oncontextoverflow",
			"append", "clone", "destroy", "measureContextUsage", "prompt",
			"promptStreaming", "constructor"},
		Default:     "downloadable",
		PerLanguage: map[string]string{},
	},
	"LanguageDetector": {
		OwnNames: []string{"length", "name", "prototype", "availability", "create"},
		PrototypeNames: []string{"expectedInputLanguages", "inputQuota", "destroy",
			"detect", "measureInputUsage", "constructor"},
		Default: "available",
		PerLanguage: map[string]string{
			"en": "available", "fr": "available", "es": "available", "de": "available",
			"ru": "available", "pt": "available", "it": "available", "zh": "available",
			"ja": "available", "pl": "available",
			"xx": "unavailable",
		},
	},
	"Translator": {
		OwnNames: []string{"length", "name", "prototype", "availability", "create"},
		PrototypeNames: []string{"inputQuota", "sourceLanguage", "targetLanguage",
			"destroy", "measureInputUsage", "translate", "translateStreaming",
			"constructor"},
		// MEASURED: Translator.availability() with no descriptor THROWS.
		Default: "",
		PerLanguage: map[string]string{
			"de": "downloadable", "es": "downloadable", "fr": "downloadable",
			"it": "downloadable", "ja": "downloadable", "pl": "downloadable",
			"pt": "downloadable", "ru": "downloadable", "zh": "downloadable",
			// en->en is unavailable: Chrome refuses a no-op translation.
			"en": "unavailable", "xx": "unavailable",
		},
	},
}

// liveMeasuredAIArgumentRequired holds Chrome's wording for a constructor whose
// availability refuses an empty descriptor.
var liveMeasuredAIArgumentRequired = map[string]string{
	"Translator": "Failed to execute 'availability' on 'Translator': " +
		"1 argument required, but only 0 present.",
}

// liveMeasuredAIAvailability reports the measured answer for one language. An
// empty language asks for the no-descriptor answer. A language the measurement
// does not cover falls back to "unavailable", which is what Chrome answered for
// every language it does not support, including the bogus "xx".
func liveMeasuredAIAvailability(api, language string) string {
	measured, ok := liveMeasuredAIAPIs[api]
	if !ok {
		return ""
	}
	if language == "" {
		return measured.Default
	}
	if state, ok := measured.PerLanguage[language]; ok {
		return state
	}
	return "unavailable"
}

// liveAIAPINames lists the measured constructors, sorted, so both hosts install
// the same set from one table.
func liveAIAPINames() []string {
	names := make([]string, 0, len(liveMeasuredAIAPIs))
	for name := range liveMeasuredAIAPIs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// installLiveAIAPIs defines the measured constructors on the realm global.
//
// Each is a real constructor function with a prototype carrying the measured
// names, an `availability` that answers from the measured table, and a `create`
// that rejects the way an unavailable model does. It must run BEFORE the global
// enumerable aligner, so the aligner finds the names present and leaves them
// alone instead of replacing them with stubs.
func installLiveAIAPIs(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	// Defined rather than Set, so a name real Chrome reports as non-enumerable
	// on a constructor stays non-enumerable here too.
	define := func(target vm.LiveObject, key string, value vm.LiveValue) error {
		owner, ok := target.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		})
		if !ok {
			return fmt.Errorf("AI fixture target %T has no property storage", target)
		}
		_, err := owner.DefineOwnProperty(str(key), vm.LiveProperty{
			Value: value, Writable: true, Configurable: true})
		return err
	}
	for _, name := range liveAIAPINames() {
		api, apiName := liveMeasuredAIAPIs[name], name
		prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		constructor, err := r.NativeFunction(apiName, 0, true,
			func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				// Chrome refuses direct construction of these; the factory is
				// `create`. Illegal constructor is Chrome's own wording.
				record("window."+apiName, nil)
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
			})
		if err != nil {
			return err
		}
		// The prototype names are presence only: the SDK reads the name list,
		// and a working summarize() is not something this realm can honestly
		// provide. Each is an own property holding undefined, as a measured
		// accessor's value would read before a model exists.
		for _, member := range api.PrototypeNames {
			if member == "constructor" {
				if err = define(prototype, "constructor",
					vm.LiveValue{Object: constructor}); err != nil {
					return err
				}
				continue
			}
			if err = define(prototype, member, undef); err != nil {
				return err
			}
		}
		if err = define(constructor, "prototype",
			vm.LiveValue{Object: prototype}); err != nil {
			return err
		}
		availability, err := r.NativeFunction("availability", 0, false,
			func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				language, err := liveAIDescriptorLanguage(r, apiName, args)
				if err != nil {
					return vm.LiveValue{}, err
				}
				record(apiName+".availability", []vm.LiveValue{str(language)})
				if language == "" {
					if message, refused := liveMeasuredAIArgumentRequired[apiName]; refused {
						return vm.LiveValue{}, r.Coercion.TypeError(message)
					}
				}
				return r.FulfilledPromise(str(liveMeasuredAIAvailability(apiName, language)))
			})
		if err != nil {
			return err
		}
		if err = define(constructor, "availability",
			vm.LiveValue{Object: availability}); err != nil {
			return err
		}
		// create: measured as rejecting while the model is "downloadable"
		// without a user gesture. NotAllowedError is Chrome's wording for that
		// refusal, and it REJECTS rather than hanging, which is the property
		// that matters here.
		create, err := r.NativeFunction("create", 0, false,
			func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record(apiName+".create", nil)
				return vm.LiveValue{}, r.Coercion.TypeError(
					"Failed to execute 'create' on '" + apiName +
						"': The model is not available.")
			})
		if err != nil {
			return err
		}
		if err = define(constructor, "create",
			vm.LiveValue{Object: create}); err != nil {
			return err
		}
		if _, err = r.Global.DefineOwnProperty(str(apiName), vm.LiveProperty{
			Value: vm.LiveValue{Object: constructor}, Writable: true,
			Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	}
	return nil
}

// liveAIDescriptorLanguage pulls the language the caller asked about out of the
// descriptor. Summarizer and LanguageDetector are keyed by the first
// expectedInputLanguages entry; Translator by targetLanguage. An absent
// descriptor returns "", which is the no-argument case.
func liveAIDescriptorLanguage(r *vm.LiveCoreRealm, api string, args []vm.LiveValue) (string, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	if len(args) == 0 || args[0].Object == nil {
		return "", nil
	}
	descriptor := args[0].Object
	if api == "Translator" {
		target, err := descriptor.Get(str("targetLanguage"))
		if err != nil {
			return "", err
		}
		return liveAILanguageTag(target), nil
	}
	list, err := descriptor.Get(str("expectedInputLanguages"))
	if err != nil {
		return "", err
	}
	if list.Object == nil {
		return "", nil
	}
	first, err := list.Object.Get(str("0"))
	if err != nil {
		return "", err
	}
	return liveAILanguageTag(first), nil
}

// liveAILanguageTag reduces a BCP-47 tag to the primary subtag Chrome keys
// availability by, so "en-GB" answers as "en".
func liveAILanguageTag(value vm.LiveValue) string {
	if value.Object != nil || value.Symbol != nil ||
		value.Primitive.Kind != vm.KindString {
		return ""
	}
	tag := value.Primitive.Str
	if cut := strings.IndexByte(tag, '-'); cut > 0 {
		tag = tag[:cut]
	}
	return strings.ToLower(tag)
}

// liveAIAPIsJS renders the Node-oracle twin of installLiveAIAPIs from the SAME
// measured tables, so the two hosts cannot drift.
//
// This existed as a silent fork and it is why the async oracle has never run.
// `installLiveAIAPIs` was added (remaining.md §2.31d) to the Go realm only, so
// `-mode trace-live904` kept dying on the very throw that fix removed:
// "post-report unhandled rejection: TypeError: Cannot read properties of
// undefined (reading 'bind')" — the program finds `"Summarizer" in window`
// true, reads `Summarizer.availability`, gets undefined and `.bind`s it. With
// the Go side fixed and the JS side not, the synchronous phase stayed
// differentiated while the async phase had no reference run at all
// (remaining.md §5k).
func liveAIAPIsJS() string {
	type jsAPI struct {
		Proto   []string          `json:"proto"`
		Def     string            `json:"def"`
		PerLang map[string]string `json:"perLang"`
		Key     string            `json:"key"`
	}
	table := map[string]jsAPI{}
	for _, name := range liveAIAPINames() {
		api := liveMeasuredAIAPIs[name]
		key := "expectedInputLanguages"
		if name == "Translator" {
			key = "targetLanguage"
		}
		table[name] = jsAPI{Proto: api.PrototypeNames, Def: api.Default,
			PerLang: api.PerLanguage, Key: key}
	}
	tables, _ := json.Marshal(table)
	required, _ := json.Marshal(liveMeasuredAIArgumentRequired)
	return `(function(){
var aiTables=` + string(tables) + `,aiRequired=` + string(required) + `;
function mkAI(name,spec){
 function Ctor(){hostEvents.push({api:"window."+name,args:[]});throw new TypeError("Illegal constructor")}
 Object.defineProperty(Ctor,"name",{value:name,configurable:true});
 var proto={};
 for(var i=0;i<spec.proto.length;i++){var m=spec.proto[i];
  if(m==="constructor")Object.defineProperty(proto,"constructor",{value:Ctor,writable:true,configurable:true});
  else Object.defineProperty(proto,m,{value:undefined,writable:true,configurable:true})}
 // A function declaration's own "prototype" is writable but NOT configurable,
 // so defineProperty throws "Cannot redefine property"; assignment is correct.
 Ctor.prototype=proto;
 Object.defineProperty(Ctor,"availability",{value:function availability(desc){
  var lang="";
  if(desc&&typeof desc==="object"){
   if(spec.key==="targetLanguage"){if(typeof desc.targetLanguage==="string")lang=desc.targetLanguage}
   else{var a=desc.expectedInputLanguages;if(a&&a.length&&typeof a[0]==="string")lang=a[0]}}
  hostEvents.push({api:name+".availability",args:[wire(lang)]});
  if(lang===""&&Object.prototype.hasOwnProperty.call(aiRequired,name))throw new TypeError(aiRequired[name]);
  var state=lang===""?spec.def:(Object.prototype.hasOwnProperty.call(spec.perLang,lang)?spec.perLang[lang]:"unavailable");
  return Promise.resolve(state)},writable:true,configurable:true});
 Object.defineProperty(Ctor,"create",{value:function create(){
  hostEvents.push({api:name+".create",args:[]});
  throw new TypeError("Failed to execute 'create' on '"+name+"': The model is not available.")},
  writable:true,configurable:true});
 Object.defineProperty(globalThis,name,{value:Ctor,writable:true,enumerable:true,configurable:true})}
var aiNames=Object.keys(aiTables).sort();
for(var i=0;i<aiNames.length;i++)mkAI(aiNames[i],aiTables[aiNames[i]]);
})();
`
}
