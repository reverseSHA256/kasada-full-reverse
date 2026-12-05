package main

// Host surfaces the nullish-access attribution named, and nothing else.
//
// With the window globals corrected, 19 of our /tl rows were still
// `Cannot read properties of undefined (reading '<28 random letters>')` while
// the real browser's whole body carries TWO error rows. The attribution hook
// (LiveCoreRealm.NullishAccessHook, reported in go-nullish-904.json) named the
// member chain behind every one, and they group tightly:
//
//	~11  attachShadow, on Element.prototype and on created elements
//	  4  WebGLRenderingContext/WebGL2RenderingContext.prototype.getParameter
//	  2  Intl.NumberFormat, Intl.Collator
//	  2  document.hasFocus
//	  2  performance.getEntriesByType("visibility-state" / "resource")
//
// Intl is confirmed independently by the row diff: the browser emits a
// resolvedOptions list beginning "locale,en-GB","type,cardinal","notation,
// standard" — Intl.PluralRules — and liveintl.go installs DateTimeFormat only.
//
// MEASURED in real headed Google Chrome 155.0.8059.85, navigator.webdriver
// false, on https://sso.secureserver.net
// (evidence/2026-10-21/chrome-fp429/missingsurfaces.json). Every descriptor
// flag, function length and error message below was read from that capture.
import (
	"fmt"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveIntlNumberFormatOptions is Intl.NumberFormat().resolvedOptions() in
// Chrome's own key order. Order matters: the program flattens the object and a
// map would not preserve it.
var liveIntlNumberFormatOptions = [][2]string{
	{"locale", "en-GB"},
	{"numberingSystem", "latn"},
	{"style", "decimal"},
	{"minimumIntegerDigits", "1"},
	{"minimumFractionDigits", "0"},
	{"maximumFractionDigits", "3"},
	{"useGrouping", "auto"},
	{"notation", "standard"},
	{"signDisplay", "auto"},
	{"roundingIncrement", "1"},
	{"roundingMode", "halfExpand"},
	{"roundingPriority", "auto"},
	{"trailingZeroDisplay", "auto"},
}

// liveIntlCollatorOptions is Intl.Collator().resolvedOptions().
var liveIntlCollatorOptions = [][2]string{
	{"locale", "en-GB"},
	{"usage", "sort"},
	{"sensitivity", "variant"},
	{"ignorePunctuation", "false"},
	{"collation", "default"},
	{"numeric", "false"},
	{"caseFirst", "false"},
}

// liveIntlPluralRulesOptions is Intl.PluralRules().resolvedOptions(). Note
// `pluralCategories` is an ARRAY in Chrome ("one","other"); it is stored here
// as the comma-joined form the capture recorded and rebuilt as an array below,
// because a flattened string would differ from the browser's.
var liveIntlPluralRulesOptions = [][2]string{
	{"locale", "en-GB"},
	{"type", "cardinal"},
	{"notation", "standard"},
	{"minimumIntegerDigits", "1"},
	{"minimumFractionDigits", "0"},
	{"maximumFractionDigits", "3"},
	{"pluralCategories", "one,other"},
	{"roundingIncrement", "1"},
	{"roundingMode", "halfExpand"},
	{"roundingPriority", "auto"},
	{"trailingZeroDisplay", "auto"},
}

// liveShadowRootProtoMembers are the own member names of ShadowRoot.prototype.
// liveShadowRoots marks objects created by attachShadow.
var liveShadowRoots = map[vm.LiveObject]bool{}

// liveOpenShadowRoots maps a host element to its open shadow root.
var liveOpenShadowRoots = map[vm.LiveObject]vm.LiveObject{}

var liveShadowRootProtoMembers = []string{"mode", "host", "onslotchange", "innerHTML", "delegatesFocus", "slotAssignment", "serializable", "clonable", "activeElement", "styleSheets", "pointerLockElement", "fullscreenElement", "adoptedStyleSheets", "pictureInPictureElement", "customElementRegistry", "elementFromPoint", "elementsFromPoint", "getAnimations", "getHTML", "getSelection", "setHTMLUnsafe", "setHTML", "constructor", "referenceTarget"}

// liveAttachShadowSecondError is Chrome's message for a second attachShadow on
// the same host, measured verbatim.
const liveAttachShadowSecondError = "Failed to execute 'attachShadow' on 'Element': Shadow root cannot be created on a host which already hosts a shadow tree."

// installLiveMissingSurfaces adds the measured surfaces. Each one is skipped
// when it already exists, so this never shadows a working implementation.
func installLiveMissingSurfaces(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (map[string]bool, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	added := map[string]bool{}
	// --- Intl.NumberFormat / Collator / PluralRules -------------------------
	intlValue, err := r.Global.Get(str("Intl"))
	if err != nil {
		return added, err
	}
	if intl, ok := intlValue.Object.(vm.LiveOwnPropertyObject); ok && intlValue.Object != nil {
		definer, canDefine := intlValue.Object.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		})
		for _, spec := range []struct {
			Name    string
			Options [][2]string
		}{
			{"NumberFormat", liveIntlNumberFormatOptions},
			{"Collator", liveIntlCollatorOptions},
			{"PluralRules", liveIntlPluralRulesOptions},
		} {
			if !canDefine {
				break
			}
			if existing, _, e := intl.OwnProperty(str(spec.Name)); e == nil && existing.Value.Object != nil {
				continue
			}
			options := spec.Options
			name := spec.Name
			prototype, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if e != nil {
				return added, e
			}
			resolved, e := r.NativeFunction("resolvedOptions", 0, false,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					record("Intl."+name+".resolvedOptions", nil)
					out, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
					if e != nil {
						return vm.LiveValue{}, e
					}
					for _, pair := range options {
						// pluralCategories is an array in Chrome, not the
						// comma-joined string the capture flattened it to.
						if pair[0] == "pluralCategories" {
							parts := splitLiveCommaList(pair[1])
							list, e := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
							if e != nil {
								return vm.LiveValue{}, e
							}
							for i, part := range parts {
								if e = list.Set(str(fmt.Sprint(i)), str(part)); e != nil {
									return vm.LiveValue{}, e
								}
							}
							if e = out.Set(str(pair[0]), vm.LiveValue{Object: list}); e != nil {
								return vm.LiveValue{}, e
							}
							continue
						}
						if e = out.Set(str(pair[0]), liveOptionValue(pair[1])); e != nil {
							return vm.LiveValue{}, e
						}
					}
					return vm.LiveValue{Object: out}, nil
				})
			if e != nil {
				return added, e
			}
			if _, e = prototype.DefineOwnProperty(str("resolvedOptions"), vm.LiveProperty{
				Value: vm.LiveValue{Object: resolved}, Writable: true, Configurable: true}); e != nil {
				return added, e
			}
			constructor, e := r.NativeFunction(name, 0, true,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					record("Intl."+name, nil)
					instance, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: prototype}, r.Coercion)
					if e != nil {
						return vm.LiveValue{}, e
					}
					return vm.LiveValue{Object: instance}, nil
				})
			if e != nil {
				return added, e
			}
			if _, e = constructor.DefineOwnProperty(str("prototype"),
				vm.LiveProperty{Value: vm.LiveValue{Object: prototype}}); e != nil {
				return added, e
			}
			if _, e = prototype.DefineOwnProperty(str("constructor"), vm.LiveProperty{
				Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true}); e != nil {
				return added, e
			}
			if _, e = definer.DefineOwnProperty(str(name), vm.LiveProperty{
				Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true}); e != nil {
				return added, e
			}
			added["Intl."+name] = true
		}
	}
	// --- document.hasFocus --------------------------------------------------
	// MEASURED: own member of Document.prototype, length 0, and it returns
	// TRUE on the live page. Our realm answered undefined, so the program's
	// `document.hasFocus()` call had no function to call.
	documentValue, err := r.Global.Get(str("document"))
	if err != nil {
		return added, err
	}
	if documentValue.Object != nil {
		if existing, e := documentValue.Object.Get(str("hasFocus")); e == nil && existing.Object == nil {
			if definer, ok := documentValue.Object.(interface {
				DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
			}); ok {
				hasFocus, e := r.NativeFunction("hasFocus", 0, false,
					func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
						record("document.hasFocus", nil)
						// Chrome: the hidden /fp iframe never has focus (decrypted
						// real body row 277 = false, §11.71).
						return vm.LivePrimitive(vm.Bool(false)), nil
					})
				if e != nil {
					return added, e
				}
				if _, e = definer.DefineOwnProperty(str("hasFocus"), vm.LiveProperty{
					Value: vm.LiveValue{Object: hasFocus}, Writable: true,
					Enumerable: true, Configurable: true}); e != nil {
					return added, e
				}
				added["document.hasFocus"] = true
			}
		}
	}
	// --- WebGL context prototypes' getParameter -----------------------------
	// MEASURED: both WebGLRenderingContext.prototype and
	// WebGL2RenderingContext.prototype exist and carry getParameter as an
	// enumerable, configurable, writable member of length 1. The program reads
	// it OFF THE PROTOTYPE (four of the attributed accesses), which is a
	// tamper check: a patched getParameter is visible there even if the
	// instance looks clean. The live GL answers come from livegldata.go, so
	// this delegates to the same table rather than inventing a second one.
	for _, name := range []string{"WebGLRenderingContext", "WebGL2RenderingContext"} {
		value, e := r.Global.Get(str(name))
		if e != nil {
			return added, e
		}
		if value.Object == nil {
			continue
		}
		prototype, e := value.Object.Get(str("prototype"))
		if e != nil || prototype.Object == nil {
			continue
		}
		if existing, e := prototype.Object.Get(str("getParameter")); e == nil && existing.Object != nil {
			continue
		}
		definer, ok := prototype.Object.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		})
		if !ok {
			continue
		}
		context := name
		// Called on the PROTOTYPE rather than on a context, which is what the
		// program does, Chrome throws Illegal invocation: the prototype is not
		// a rendering context.
		getParameter, e := r.NativeFunction("getParameter", 1, false,
			func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
				record(context+".prototype.getParameter", nil)
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
			})
		if e != nil {
			return added, e
		}
		if _, e = definer.DefineOwnProperty(str("getParameter"), vm.LiveProperty{
			Value: vm.LiveValue{Object: getParameter}, Writable: true,
			Enumerable: true, Configurable: true}); e != nil {
			return added, e
		}
		added[name+".prototype.getParameter"] = true
	}
	// --- parent.document / parent.location ---------------------------------
	// The /fp program runs in a SAME-ORIGIN iframe, so `parent.document` and
	// `parent.location` are real objects it can reach. Our `parent` was a bare
	// object carrying only postMessage, so `parent.document.hasFocus()` and
	// `parent.location.origin` both read a property off undefined.
	//
	// They are pointed at the realm's OWN document and location rather than at
	// a second fabricated page: the two documents are same-origin by
	// construction here, and inventing a separate identity would let origin and
	// href disagree with the fixture's own page, which the program also reads
	// directly.
	parentValue, err := r.Global.Get(str("parent"))
	if err != nil {
		return added, err
	}
	if parentValue.Object != nil {
		for _, name := range []string{"document", "location"} {
			existing, e := parentValue.Object.Get(str(name))
			if e != nil || existing.Object != nil {
				continue
			}
			own, e := r.Global.Get(str(name))
			if e != nil || own.Object == nil {
				continue
			}
			if e = parentValue.Object.Set(str(name), own); e != nil {
				return added, e
			}
			added["parent."+name] = true
		}
	}
	// --- performance.getEntriesByType --------------------------------------
	performanceValue, err := r.Global.Get(str("performance"))
	if err != nil {
		return added, err
	}
	if performanceValue.Object != nil {
		if existing, e := performanceValue.Object.Get(str("getEntriesByType")); e == nil && existing.Object == nil {
			if definer, ok := performanceValue.Object.(interface {
				DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
			}); ok {
				entries, e := r.NativeFunction("getEntriesByType", 1, false,
					func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
						kind := ""
						if len(args) > 0 && args[0].Object == nil && args[0].Symbol == nil {
							kind = args[0].Primitive.Str
						}
						record("performance.getEntriesByType", []vm.LiveValue{str(kind)})
						list, e := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
						if e != nil {
							return vm.LiveValue{}, e
						}
						shape, known := livePerfEntries[kind]
						if !known {
							// An unknown type is an EMPTY list, which is what
							// Chrome answers; it is not an error.
							return vm.LiveValue{Object: list}, nil
						}
						if kind == "resource" && liveResourceIPSEntry && liveFPSession != nil &&
							strings.Contains(liveFPSession.ScriptURL, "ips.js") {
							shape = liveIPSResourceEntry(shape)
						}
						for index := 0; index < shape.Count; index++ {
							entry, e := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
							if e != nil {
								return vm.LiveValue{}, e
							}
							for _, field := range shape.Fields {
								if e = entry.Set(str(field[0]), liveOptionValue(field[1])); e != nil {
									return vm.LiveValue{}, e
								}
							}
							if _, e = entry.DefineOwnProperty(vm.LiveToStringTagKey(),
								vm.LiveProperty{Value: str(shape.Tag), Configurable: true}); e != nil {
								return vm.LiveValue{}, e
							}
							if e = list.Set(str(fmt.Sprint(index)), vm.LiveValue{Object: entry}); e != nil {
								return vm.LiveValue{}, e
							}
						}
						return vm.LiveValue{Object: list}, nil
					})
				if e != nil {
					return added, e
				}
				if _, e = definer.DefineOwnProperty(str("getEntriesByType"), vm.LiveProperty{
					Value: vm.LiveValue{Object: entries}, Writable: true,
					Enumerable: true, Configurable: true}); e != nil {
					return added, e
				}
				added["performance.getEntriesByType"] = true
			}
		}
	}
	// --- Element.prototype.attachShadow ------------------------------------
	elementValue, err := r.Global.Get(str("Element"))
	if err != nil {
		return added, err
	}
	if elementValue.Object != nil {
		prototype, e := elementValue.Object.Get(str("prototype"))
		if e == nil && prototype.Object != nil {
			if existing, e := prototype.Object.Get(str("attachShadow")); e == nil && existing.Object == nil {
				if definer, ok := prototype.Object.(interface {
					DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
				}); ok {
					function, e := liveAttachShadowFunction(r, record)
					if e != nil {
						return added, e
					}
					if _, e = definer.DefineOwnProperty(str("attachShadow"), vm.LiveProperty{
						Value: function, Writable: true, Enumerable: true,
						Configurable: true}); e != nil {
						return added, e
					}
					added["Element.prototype.attachShadow"] = true
				}
			}
		}
	}
	return added, nil
}

// splitLiveCommaList splits the capture's flattened array form.
func splitLiveCommaList(text string) []string {
	out := []string{}
	start := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == ',' {
			if i > start {
				out = append(out, text[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// liveOptionValue turns a captured option string back into the type Chrome
// reports. resolvedOptions mixes strings, numbers and booleans, and emitting
// "false" where Chrome emits false would differ in the flattened row.
func liveOptionValue(text string) vm.LiveValue {
	switch text {
	case "true":
		return vm.LivePrimitive(vm.Bool(true))
	case "false":
		return vm.LivePrimitive(vm.Bool(false))
	}
	if len(text) > 0 && text[0] >= '0' && text[0] <= '9' {
		number := 0.0
		for i := 0; i < len(text); i++ {
			if text[i] < '0' || text[i] > '9' {
				return vm.LivePrimitive(vm.String(text))
			}
			number = number*10 + float64(text[i]-'0')
		}
		return vm.LivePrimitive(vm.Number(number))
	}
	return vm.LivePrimitive(vm.String(text))
}

// liveAttachShadowFunction builds Element.prototype.attachShadow.
//
// MEASURED: own member of Element.prototype, name "attachShadow", length 1,
// enumerable, configurable and writable; it returns a [object ShadowRoot]
// whose `mode` is the requested mode and whose `host` is the element; both
// "open" and "closed" are accepted; and a SECOND call on the same host throws
// the message in liveAttachShadowSecondError verbatim.
//
// The program calls it nine times in our run through two different paths —
// `document.createElement("p").attachShadow({mode:"open"})` and reads of
// `Element.prototype.attachShadow.toString/length/name` — which is a tamper
// check on both the instance and the prototype.
func liveAttachShadowFunction(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (vm.LiveValue, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	hosts := map[vm.LiveObject]bool{}
	// nodeProto stands in for DocumentFragment/Node.prototype above
	// ShadowRoot.prototype. The live program appends an <input> to a closed
	// shadow root; without appendChild that collector row became a TypeError
	// (chrome-cold-netlog row diff, 2026-10-25). Children are kept per root.
	nodeProto, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return vm.LiveValue{}, err
	}
	children := map[vm.LiveObject][]vm.LiveValue{}
	for _, m := range []struct {
		name string
		body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
	}{
		{"appendChild", func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			if this.Object == nil {
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
			}
			if len(args) == 0 || args[0].Object == nil {
				return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'appendChild' on 'Node': parameter 1 is not of type 'Node'.")
			}
			children[this.Object] = append(children[this.Object], args[0])
			_ = args[0].Object.Set(str("parentNode"), this)
			record("ShadowRoot.appendChild", nil)
			return args[0], nil
		}},
		{"removeChild", func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			if this.Object == nil || len(args) == 0 || args[0].Object == nil {
				return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'removeChild' on 'Node': parameter 1 is not of type 'Node'.")
			}
			list := children[this.Object]
			for i, c := range list {
				if c.Object == args[0].Object {
					children[this.Object] = append(list[:i:i], list[i+1:]...)
					_ = args[0].Object.Set(str("parentNode"), vm.LivePrimitive(vm.Null()))
					return args[0], nil
				}
			}
			return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'removeChild' on 'Node': The node to be removed is not a child of this node.")
		}},
	} {
		f, err := r.NativeFunction(m.name, 1, false, m.body)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if _, err = nodeProto.DefineOwnProperty(str(m.name), vm.LiveProperty{
			Value: vm.LiveValue{Object: f}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return vm.LiveValue{}, err
		}
	}
	function, err := r.NativeFunction("attachShadow", 1, false,
		func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			mode := ""
			if len(args) > 0 && args[0].Object != nil {
				value, err := args[0].Object.Get(str("mode"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				if value.Object == nil && value.Symbol == nil {
					mode = value.Primitive.Str
				}
			}
			record("Element.attachShadow", []vm.LiveValue{str(mode)})
			if this.Object == nil {
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
			}
			if hosts[this.Object] {
				return vm.LiveValue{}, r.Coercion.TypeError(liveAttachShadowSecondError)
			}
			hosts[this.Object] = true
			root, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: nodeProto}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			// The measured member NAMES of ShadowRoot.prototype. Their values
			// are not measured here, so each is an accessor that throws
			// Illegal invocation — which is what Chrome does for a WebIDL
			// accessor reached without a real receiver, and what the row diff
			// shows the browser reporting.
			// Attributes answer for a real ShadowRoot instance and throw Illegal
			// invocation for any other receiver (prototype reads); methods are
			// functions, as on Chrome's ShadowRoot.prototype. Throwing for every
			// read made row 145 an "Illegal invocation" error where Chrome's
			// closed root gives styleSheets [] (decrypted bodies, §11.72).
			emptyList := func() (vm.LiveValue, error) {
				a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
				return vm.LiveValue{Object: a}, err
			}
			null := vm.LivePrimitive(vm.Null())
			attributes := map[string]func() (vm.LiveValue, error){
				"onslotchange":            func() (vm.LiveValue, error) { return null, nil },
				"innerHTML":               func() (vm.LiveValue, error) { return str(""), nil },
				"delegatesFocus":          func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Bool(false)), nil },
				"slotAssignment":          func() (vm.LiveValue, error) { return str("named"), nil },
				"serializable":            func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Bool(false)), nil },
				"clonable":                func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Bool(false)), nil },
				"activeElement":           func() (vm.LiveValue, error) { return null, nil },
				"styleSheets":             emptyList,
				"pointerLockElement":      func() (vm.LiveValue, error) { return null, nil },
				"fullscreenElement":       func() (vm.LiveValue, error) { return null, nil },
				"adoptedStyleSheets":      emptyList,
				"pictureInPictureElement": func() (vm.LiveValue, error) { return null, nil },
				"customElementRegistry":   func() (vm.LiveValue, error) { return null, nil },
				"referenceTarget":         func() (vm.LiveValue, error) { return null, nil },
			}
			methods := map[string]func() (vm.LiveValue, error){
				"elementFromPoint":  func() (vm.LiveValue, error) { return null, nil },
				"elementsFromPoint": emptyList,
				"getAnimations":     emptyList,
				"getHTML":           func() (vm.LiveValue, error) { return str(""), nil },
				"getSelection":      func() (vm.LiveValue, error) { return null, nil },
				"setHTMLUnsafe":     func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Undefined()), nil },
				"setHTML":           func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Undefined()), nil },
			}
			for _, member := range liveShadowRootProtoMembers {
				if member == "mode" || member == "host" || member == "constructor" {
					continue
				}
				if body, ok := methods[member]; ok {
					f, err := r.NativeFunction(member, 0, false, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
						if !liveShadowRoots[this.Object] {
							return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
						}
						return body()
					})
					if err != nil {
						return vm.LiveValue{}, err
					}
					if _, err = prototype.DefineOwnProperty(str(member), vm.LiveProperty{
						Value: vm.LiveValue{Object: f}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
						return vm.LiveValue{}, err
					}
					continue
				}
				value := attributes[member]
				getter, err := r.NativeFunction("get "+member, 0, false,
					func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
						if value == nil || !liveShadowRoots[this.Object] {
							return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
						}
						return value()
					})
				if err != nil {
					return vm.LiveValue{}, err
				}
				if _, err = prototype.DefineOwnProperty(str(member), vm.LiveProperty{
					Accessor: true, Getter: vm.LiveValue{Object: getter},
					Enumerable: true, Configurable: true}); err != nil {
					return vm.LiveValue{}, err
				}
			}
			if _, err = prototype.DefineOwnProperty(vm.LiveToStringTagKey(),
				vm.LiveProperty{Value: str("ShadowRoot"), Configurable: true}); err != nil {
				return vm.LiveValue{}, err
			}
			liveShadowRoots[root] = true
			if mode == "open" {
				liveOpenShadowRoots[this.Object] = root
			}
			if _, err = root.SetPrototypeOf(vm.LiveValue{Object: prototype}); err != nil {
				return vm.LiveValue{}, err
			}
			if err = root.Set(str("mode"), str(mode)); err != nil {
				return vm.LiveValue{}, err
			}
			if err = root.Set(str("host"), this); err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: root}, nil
		})
	if err != nil {
		return vm.LiveValue{}, err
	}
	return vm.LiveValue{Object: function}, nil
}

// Measured performance entries.
//
// `performance` is only a tagged window-surface stub in our realm, so
// getEntriesByType was undefined and the program's read of entry[0] landed on
// undefined. MEASURED on the live page: Chrome answers 1 VisibilityStateEntry,
// 1 PerformanceNavigationTiming, 2 PerformancePaintTiming and 63
// PerformanceResourceTiming. The FIRST entry of each is recorded with its
// toJSON fields; Count is what Chrome returned on that page.
//
// Scope, stated plainly: this returns Count entries all shaped like the FIRST
// one, with its measured field values. That is enough for the tamper check the
// program performs (entry[0] must be an object whose random key reads as
// undefined) and it is NOT a faithful resource-timing log — the 63 resource
// entries describe that page's own loads, which are not ours.
type livePerfEntryShape struct {
	Tag    string
	Count  int
	Fields [][2]string
}

var livePerfEntries = map[string]livePerfEntryShape{
	"visibility-state": {Tag: "VisibilityStateEntry", Count: 1, Fields: [][2]string{
		{"name", "visible"},
		{"entryType", "visibility-state"},
		{"startTime", "0"},
		{"duration", "0"},
		{"navigationId", "8426"},
	}},
	"navigation": {Tag: "PerformanceNavigationTiming", Count: 1, Fields: [][2]string{
		{"name", "https://sso.secureserver.net/"},
		{"entryType", "navigation"},
		{"startTime", "0"},
		{"duration", "1649"},
		{"navigationId", "8426"},
		{"initiatorType", "navigation"},
		{"deliveryType", ""},
		{"nextHopProtocol", "http/1.1"},
		{"renderBlockingStatus", "non-blocking"},
		{"contentType", "text/html"},
		{"contentEncoding", "gzip"},
		{"workerStart", "0.5"},
		{"workerRouterEvaluationStart", "0"},
		{"workerCacheLookupStart", "0"},
		{"workerMatchedSourceType", ""},
		{"workerFinalSourceType", ""},
		{"redirectStart", "0"},
		{"redirectEnd", "0"},
		{"fetchStart", "0.6000000014901161"},
		{"domainLookupStart", "0.8000000044703484"},
		{"domainLookupEnd", "0.8000000044703484"},
		{"connectStart", "0.8000000044703484"},
		{"secureConnectionStart", "0.8000000044703484"},
		{"connectEnd", "14.200000002980232"},
		{"requestStart", "14.200000002980232"},
		{"responseStart", "976.3000000044703"},
		{"firstInterimResponseStart", "0"},
		{"finalResponseHeadersStart", "976.3000000044703"},
		{"responseEnd", "979.4000000059605"},
		{"transferSize", "26643"},
		{"encodedBodySize", "26343"},
		{"decodedBodySize", "127939"},
		{"responseStatus", "200"},
		{"serverTiming", "[]"},
		{"unloadEventStart", "0"},
		{"unloadEventEnd", "0"},
		{"domInteractive", "1026.9000000059605"},
		{"domContentLoadedEventStart", "1647"},
		{"domContentLoadedEventEnd", "1647.3000000044703"},
		{"domComplete", "1647.4000000059605"},
		{"loadEventStart", "1647.4000000059605"},
		{"loadEventEnd", "1649"},
		{"type", "navigate"},
		{"redirectCount", "0"},
		{"activationStart", "0"},
		{"criticalCHRestart", "0"},
		{"notRestoredReasons", "None"},
		{"confidence", "{'randomizedTriggerRate': 0.4994798, 'value': 'high'}"},
	}},
	"paint": {Tag: "PerformancePaintTiming", Count: 2, Fields: [][2]string{
		{"name", "first-paint"},
		{"entryType", "paint"},
		{"startTime", "1064"},
		{"duration", "0"},
		{"navigationId", "8426"},
		{"paintTime", "1026.7000000029802"},
		{"presentationTime", "1064"},
	}},
	"resource": {Tag: "PerformanceResourceTiming", Count: 63, Fields: [][2]string{
		{"name", "https://sso.secureserver.net/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/p.js?v=20747"},
		{"entryType", "resource"},
		{"startTime", "986.4000000059605"},
		{"duration", "7"},
		{"navigationId", "8426"},
		{"initiatorType", "script"},
		{"deliveryType", "cache-storage"},
		{"nextHopProtocol", ""},
		{"renderBlockingStatus", "blocking"},
		{"contentType", "text/javascript"},
		{"contentEncoding", "br"},
		{"workerStart", "987.6000000014901"},
		{"workerRouterEvaluationStart", "0"},
		{"workerCacheLookupStart", "0"},
		{"workerMatchedSourceType", ""},
		{"workerFinalSourceType", ""},
		{"redirectStart", "0"},
		{"redirectEnd", "0"},
		{"fetchStart", "987.7000000029802"},
		{"domainLookupStart", "987.7000000029802"},
		{"domainLookupEnd", "987.7000000029802"},
		{"connectStart", "987.7000000029802"},
		{"secureConnectionStart", "987.7000000029802"},
		{"connectEnd", "987.7000000029802"},
		{"requestStart", "987.7000000029802"},
		{"responseStart", "993.2000000029802"},
		{"firstInterimResponseStart", "993.2000000029802"},
		{"finalResponseHeadersStart", "0"},
		{"responseEnd", "993.4000000059605"},
		{"transferSize", "0"},
		{"encodedBodySize", "164447"},
		{"decodedBodySize", "164447"},
		{"responseStatus", "200"},
		{"serverTiming", "[]"},
	}},
}

// installLiveIframeElement gives the SECOND (iframe) realm an `Element`
// constructor with a prototype.
//
// The nullish-access attribution named this precisely. Four of our rows are
// `Cannot read properties of undefined (reading 'prototype')`, and with reads
// kept in PROGRAM order the chain is `<local> > Element > prototype` — a
// window-like receiver whose `Element` is undefined. The page realm gets
// `Element` from the window surface, which liveiframe.go notes is installed on
// the main realm only; the clean realm gets a curated list of globals and
// `Element` is not on it. So `iframe.contentWindow.Element.prototype` throws
// for us and does not in a browser.
//
// Reading a constructor out of a fresh same-origin iframe is the standard way
// to obtain unpatched natives, so the program having this chain is expected
// rather than surprising.
func installLiveIframeElement(clean *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	if existing, err := clean.Global.Get(str("Element")); err == nil && existing.Object != nil {
		return nil
	}
	prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
	if err != nil {
		return err
	}
	attachShadow, err := liveAttachShadowFunction(clean, record)
	if err != nil {
		return err
	}
	if _, err = prototype.DefineOwnProperty(str("attachShadow"), vm.LiveProperty{
		Value: attachShadow, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	if _, err = prototype.DefineOwnProperty(vm.LiveToStringTagKey(),
		vm.LiveProperty{Value: str("Element"), Configurable: true}); err != nil {
		return err
	}
	constructor, err := clean.NativeFunction("Element", 0, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			// Chrome refuses `new Element()`: the interface is not
			// constructible from script.
			return vm.LiveValue{}, clean.Coercion.TypeError("Illegal constructor")
		})
	if err != nil {
		return err
	}
	if _, err = constructor.DefineOwnProperty(str("prototype"),
		vm.LiveProperty{Value: vm.LiveValue{Object: prototype}}); err != nil {
		return err
	}
	if _, err = prototype.DefineOwnProperty(str("constructor"), vm.LiveProperty{
		Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	_, err = clean.Global.DefineOwnProperty(str("Element"), vm.LiveProperty{
		Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true})
	return err
}
