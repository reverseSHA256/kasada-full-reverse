package main

// navigator and screen as Chrome shapes them: no own properties on the
// instance, every member an ENUMERABLE ACCESSOR on Navigator.prototype /
// Screen.prototype, in Blink's declaration order, with `constructor` as a
// non-enumerable data property. The 904 program walks those descriptors —
// fields nl, wdd, dpi, bas and spd all read getOwnPropertyDescriptor on the
// prototype — so a fixture with own data properties answers "n/a".
//
// Names and descriptor kinds come from the Chrome capture
// (livechromeprotodata.go). VALUES are the fixture's declared device, not the
// captured machine: the capture is headless, where webdriver is true, the
// screen is the headless window and hardwareConcurrency is the build host's.
// A captured name the declared tables do not cover gets a declared stub of the
// captured type, so the SHAPE is Chrome's and the value is honest about being
// invented.
import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// browserProtoStub is the declared value for a captured member the fixture has
// no real value for.
func browserProtoStub(entry chromeMemberEntry) any {
	switch entry.Kind {
	case "string":
		return ""
	case "number":
		return 0.0
	case "boolean":
		return false
	case "function":
		name := entry.FuncName
		if name == "" {
			name = entry.Name
		}
		return domFn{Name: name, Len: entry.Length, Kind: "const"}
	case "object":
		return domObj{}
	}
	return nil
}

// browserProtoMembers merges the declared value tables onto the captured member
// list, in the captured order. Declared names Chrome does not have are
// appended, so nothing the program already reads disappears.
func browserProtoMembers(captured []chromeMemberEntry, declared ...map[string]any) ([]domKV, []string) {
	value := func(name string) (any, bool) {
		for _, table := range declared {
			if v, ok := table[name]; ok {
				return v, true
			}
		}
		return nil, false
	}
	members, stubbed := []domKV{}, []string{}
	seen := map[string]bool{}
	for _, entry := range captured {
		if entry.Name == "constructor" {
			// Installed separately: Chrome keeps it a non-enumerable data
			// property, not an accessor.
			continue
		}
		seen[entry.Name] = true
		if v, ok := value(entry.Name); ok {
			members = append(members, domKV{entry.Name, v})
			continue
		}
		members = append(members, domKV{entry.Name, browserProtoStub(entry)})
		stubbed = append(stubbed, entry.Name)
	}
	extra := []string{}
	for _, table := range declared {
		for name := range table {
			if !seen[name] {
				extra = append(extra, name)
				seen[name] = true
			}
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		v, _ := value(name)
		members = append(members, domKV{name, v})
	}
	return members, stubbed
}

// browserNavigatorMembers and browserScreenMembers are the merged tables both
// hosts install.
func browserNavigatorMembers() ([]domKV, []string) {
	declared := map[string]any{}
	for k, v := range bootstrapBrowserFixture["navigator"] {
		declared[k] = v
	}
	extra := map[string]any{}
	for _, kv := range domNavigatorExtra {
		extra[kv.K] = kv.V
	}
	return browserProtoMembers(chromeNavigatorMembers, declared, extra)
}

func browserScreenMembers() ([]domKV, []string) {
	declared := map[string]any{}
	for k, v := range bootstrapBrowserFixture["screen"] {
		declared[k] = v
	}
	return browserProtoMembers(chromeScreenMembers, declared)
}

// bootstrapBrowserProtoJS renders the Node side from the same merged tables.
func bootstrapBrowserProtoJS() string {
	var b strings.Builder
	// domRenderJS emits rec(...) calls for declared methods, so the rendered
	// source needs it in scope; a local keeps it off the global object.
	b.WriteString("(function(){\nfunction rec(api,args){hostEvents.push({api:api,args:args||[]})}\n")
	for _, host := range []struct {
		global, ctor string
		members      func() ([]domKV, []string)
	}{
		{"navigator", "Navigator", browserNavigatorMembers},
		{"screen", "Screen", browserScreenMembers},
	} {
		members, _ := host.members()
		fmt.Fprintf(&b, "var proto_%s={};\n", host.global)
		for _, kv := range members {
			api := host.global + "." + kv.K
			fmt.Fprintf(&b, "Object.defineProperty(proto_%s,%q,{enumerable:true,configurable:true,"+
				"get:function(){hostEvents.push({api:%q,args:[]});return %s}});\n",
				host.global, kv.K, api, domRenderJS(kv.V, api))
		}
		// constructor: a non-enumerable data property, as Chrome has it.
		fmt.Fprintf(&b, "function %s(){throw new TypeError(\"Illegal constructor\")}\n"+
			"Object.defineProperty(%s,\"name\",{value:%q,configurable:true});\n"+
			"%s.prototype=proto_%s;\n"+
			"Object.defineProperty(proto_%s,\"constructor\",{value:%s,writable:true,enumerable:false,configurable:true});\n"+
			"Object.defineProperty(globalThis,%q,{value:%s,writable:true,enumerable:false,configurable:true});\n",
			host.ctor, host.ctor, host.ctor, host.ctor, host.global, host.global, host.ctor,
			host.ctor, host.ctor)
		// The instance carries NO own properties, and the global is an own
		// enumerable accessor, exactly as Chrome reports it.
		fmt.Fprintf(&b, "var fixture_%s=Object.create(proto_%s);\n"+
			"Object.defineProperty(globalThis,%q,{enumerable:true,configurable:true,"+
			"get:function(){return fixture_%s}});\n",
			host.global, host.global, host.global, host.global)
		// MEASURED in Chrome 152: window.clientInformation IS navigator — the
		// same object, not a copy. Installed immediately after navigator so the
		// own-name order matches the Go side exactly.
		if host.global == "navigator" {
			fmt.Fprintf(&b, "Object.defineProperty(globalThis,\"clientInformation\","+
				"{enumerable:true,configurable:true,get:function(){return fixture_%s}});\n",
				host.global)
		}
	}
	b.WriteString("})();")
	return b.String()
}

// installBootstrapBrowserProto is the Go side of the same merged tables.
// liveBrandedInstances is the set of objects that legitimately carry a host
// interface's brand, per interface name.
//
// Chrome's native accessors are brand-checked, not identity-checked: calling
// `Navigator.prototype.userAgent`'s getter with `{}` as the receiver throws
// `TypeError: Illegal invocation`, while calling it with ANOTHER realm's
// navigator succeeds. MEASURED on the live /fp page for navigator.plugins,
// navigator.userAgent, screen.width, window.innerWidth, PluginArray.refresh
// and PluginArray.namedItem — every one throws "Illegal invocation" on `{}`.
// (Notification.permission does NOT: it is a static getter with no receiver.)
//
// Our fixture enforced this for `performance.now` alone, so every other
// accessor accepted any receiver. The SDK reports two checks, `crs` and
// `nppm`, as `e=1` with the result **"no error thrown"** — the only two
// defects of that shape in the report, and this is the gap that matches them.
var liveBrandedInstances = map[string]map[vm.LiveObject]bool{}

// liveBrandInstance registers an object as carrying an interface's brand. The
// second realm registers its own navigator and screen here too, so a
// cross-realm read succeeds as it does in Chrome.
func liveBrandInstance(iface string, instance vm.LiveObject) {
	if liveBrandedInstances[iface] == nil {
		liveBrandedInstances[iface] = map[vm.LiveObject]bool{}
	}
	liveBrandedInstances[iface][instance] = true
}

// liveCheckBrand returns Chrome's TypeError when the receiver does not carry
// the interface's brand.
//
// LIMITATION: a branded instance from another realm is answered with THIS
// realm's value. Chrome would answer with that realm's own value. Our two
// realms report the same navigator and screen values, so the distinction is
// not observable here, but it is an approximation and not a verified match.
func liveCheckBrand(r *vm.LiveCoreRealm, iface string, receiver vm.LiveValue) error {
	if receiver.Object != nil && liveBrandedInstances[iface][receiver.Object] {
		return nil
	}
	return r.Coercion.TypeError("Illegal invocation")
}

func installBootstrapBrowserProto(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) ([]string, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	build := domValueBuilder(r, record)
	stubs := []string{}
	for _, host := range []struct {
		global, ctor string
		members      func() ([]domKV, []string)
	}{
		{"navigator", "Navigator", browserNavigatorMembers},
		{"screen", "Screen", browserScreenMembers},
	} {
		members, stubbed := host.members()
		for _, name := range stubbed {
			stubs = append(stubs, host.global+"."+name)
		}
		proto, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return nil, err
		}
		iface := host.ctor
		for _, kv := range members {
			api := host.global + "." + kv.K
			value, err := build(kv.V, api)
			if err != nil {
				return nil, err
			}
			// The SDK deliberately extends these non-constructors to read V8's
			// TypeError. The captured plaintext's rows 60/145 establish the
			// native class labels; a JavaScript toStringTag does not supply them.
			if native, ok := value.Object.(interface{ SetV8DisplayName(string) }); ok {
				switch api {
				case "navigator.plugins":
					native.SetV8DisplayName("PluginArray")
				case "navigator.mimeTypes":
					native.SetV8DisplayName("MimeTypeArray")
				}
			}
			// Brand-checked, as Chrome's native accessors are. See liveCheckBrand.
			getter, err := r.NativeFunction("get", 0, false, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
				if err := liveCheckBrand(r, iface, this); err != nil {
					record(api+":illegal-invocation", nil)
					return vm.LiveValue{}, err
				}
				record(api, nil)
				return value, nil
			})
			if err != nil {
				return nil, err
			}
			if _, err = proto.DefineOwnProperty(str(kv.K), vm.LiveProperty{Accessor: true,
				Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		}
		ctor, err := r.NativeFunction(host.ctor, 0, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
		})
		if err != nil {
			return nil, err
		}
		if _, err = ctor.DefineOwnProperty(str("prototype"),
			vm.LiveProperty{Value: vm.LiveValue{Object: proto}, Writable: true}); err != nil {
			return nil, err
		}
		if _, err = proto.DefineOwnProperty(str("constructor"),
			vm.LiveProperty{Value: vm.LiveValue{Object: ctor}, Writable: true, Configurable: true}); err != nil {
			return nil, err
		}
		if _, err = r.Global.DefineOwnProperty(str(host.ctor), vm.LiveProperty{
			Value: vm.LiveValue{Object: ctor}, Writable: true, Configurable: true}); err != nil {
			return nil, err
		}
		instance, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: proto}, r.Coercion)
		if err != nil {
			return nil, err
		}
		// The instance carries the brand the prototype accessors check for.
		liveBrandInstance(iface, instance)
		getter, err := r.NativeFunction("get", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LiveValue{Object: instance}, nil
		})
		if err != nil {
			return nil, err
		}
		if _, err = r.Global.DefineOwnProperty(str(host.global), vm.LiveProperty{Accessor: true,
			Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}); err != nil {
			return nil, err
		}
		// MEASURED in Chrome 152: window.clientInformation IS navigator — the
		// same object, not a copy. The program compares the two across realms,
		// so it has to be the identical instance and not a second navigator.
		if host.global == "navigator" {
			if _, err = r.Global.DefineOwnProperty(str("clientInformation"), vm.LiveProperty{
				Accessor: true, Getter: vm.LiveValue{Object: getter},
				Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		}
	}
	sort.Strings(stubs)
	return stubs, nil
}

// browserProtoStubReport is what the run reports: which captured member names
// the declared tables do not cover, so an invented value is never silent.
func browserProtoStubReport() map[string]any {
	_, navStubs := browserNavigatorMembers()
	_, screenStubs := browserScreenMembers()
	encoded, _ := json.Marshal(map[string][]string{"navigator": navStubs, "screen": screenStubs})
	return map[string]any{"navigator": navStubs, "screen": screenStubs,
		"count": len(navStubs) + len(screenStubs), "json": strconv.Quote(string(encoded))}
}
