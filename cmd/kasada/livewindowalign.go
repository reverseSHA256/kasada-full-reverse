package main

// Aligns the global object's own-property NAMES and ORDER to the Chrome
// capture, on both hosts.
//
// Installing the captured window surface made each realm present Chrome's
// members, but the two realms still carried their own host's extras — Node's
// global, process, Buffer, require and friends on the oracle side, the Go core
// realm's own set on ours — so Object.getOwnPropertyNames(window) and
// Object.keys(window) still differed, and the program reads both by index.
//
// This drops every own name Chrome does not have (where the property allows
// it) and then reinstates the captured names in Chrome's order. Insertion order
// is observable, which is why the reorder is a delete-and-redefine of each name
// in sequence rather than a sort.
import (
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveWindowAlignReport struct {
	Expected  int      `json:"expected"`
	Removed   []string `json:"removed_not_in_chrome"`
	Undeleted []string `json:"not_removable"`
	Missing   []string `json:"missing_from_realm"`
	Ordered   bool     `json:"own_order_matches_chrome"`
	GoOwn     int      `json:"realm_own_names"`
}

// alignLiveWindowToChrome is the Go side.
func alignLiveWindowToChrome(r *vm.LiveCoreRealm) (*liveWindowAlignReport, error) {
	order := liveWindowAlignOrder()
	out := &liveWindowAlignReport{Expected: len(order),
		Removed: []string{}, Undeleted: []string{}, Missing: []string{}}
	expected := map[string]bool{}
	for _, name := range order {
		expected[name] = true
	}
	for name := range liveWindowKeep {
		expected[name] = true
	}
	keys, err := r.Global.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.Symbol != nil {
			continue
		}
		name := key.Primitive.Str
		if expected[name] {
			continue
		}
		deleted, err := r.Global.Delete(key)
		if err != nil {
			return nil, err
		}
		if deleted {
			out.Removed = append(out.Removed, name)
			continue
		}
		out.Undeleted = append(out.Undeleted, name)
	}
	missing, err := alignLive904ObjectOrder(r, r.Global, "window", order)
	if err != nil {
		return nil, err
	}
	out.Missing = missing
	// NaN/Infinity/undefined are sealed after the final own-order pass
	// (installLive904Fixtures), so they can still be placed.
	final, err := r.Global.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, key := range final {
		if key.Symbol == nil {
			names = append(names, key.Primitive.Str)
		}
	}
	out.GoOwn = len(names)
	out.Ordered = len(names) == len(order)
	if out.Ordered {
		for index, name := range order {
			if names[index] != name {
				out.Ordered = false
				break
			}
		}
	}
	sort.Strings(out.Removed)
	sort.Strings(out.Undeleted)
	return out, nil
}

// bootstrapWindowAlignJS is the Node side of the same step, rendered from the
// same captured order. It runs LAST in the head.
func bootstrapWindowAlignJS() string {
	var b []byte
	b = append(b, "(function(){\n"+
		// Capture the reflection methods first: the loop deletes globalThis.Object
		// on its way past, and using Object after that is a ReferenceError.
		"var G=globalThis;"+
		"var defineProperty=Object.defineProperty,"+
		"getDescriptor=Object.getOwnPropertyDescriptor,"+
		"getNames=Object.getOwnPropertyNames,create=Object.create;\n"+
		"var order="...)
	b = append(b, jsStringArray(liveWindowAlignOrder())...)
	b = append(b, ";\nvar want=create(null);\n"+
		"for (var i=0;i<order.length;i++) want[order[i]]=true;\n"+
		"var keep="+jsStringArray(liveWindowKeepNames())+";\n"+
		"for (var i=0;i<keep.length;i++) want[keep[i]]=true;\n"+
		"for (var n of getNames(G)) {\n"+
		" if (want[n]) continue;\n"+
		" try { delete G[n] } catch (e) {}\n"+
		"}\n"+
		"var skipMissing=[],skipFrozen=[],skipFailed=[];\n"+
		"// Insertion order is observable: reinstate each captured name in order.\n"+
		"for (var k of order) {\n"+
		" var d;\n"+
		" try { d=getDescriptor(G,k) } catch (e) { continue }\n"+
		" if (!d) { skipMissing.push(k); continue }\n"+
		" if (!d.configurable) { skipFrozen.push(k); continue }\n"+
		" try { delete G[k]; defineProperty(G,k,d) } catch (e) { skipFailed.push(k) }\n"+
		"}\n"+
		"hostEvents.push({api:\"window.align\",args:[wire(skipMissing.length),"+
		"wire(skipFrozen.length),wire(skipFailed.length),wire(getNames(G).length)]});\n"+
		"})();"...)
	return string(b)
}

// liveWindowKeep are names the FIXTURE adds that Chrome's clean about:blank
// window does not carry, and that must survive the alignment. KPSDK is the
// page handle the /fp document creates; deleting it left the program reading
// KPSDK.now off undefined.
var liveWindowKeep = map[string]bool{
	"KPSDK": true,
	// Node's module plumbing the oracle's own fixtures were loaded through.
	// Removing these breaks the oracle before it can run, and a browser never
	// sees them because the Node-only filter already hides them from the
	// program's own enumeration.
	"require": true, "module": true, "exports": true,
	"__dirname": true, "__filename": true,
}

// bootstrapNodeOnlyGlobalsJS removes the globals Node has and a browser does
// not, so the two realms' own-name lists converge. It runs LAST, after every
// fixture has captured what it needs (settleJobs holds its own setImmediate
// reference for exactly this reason), and it never names a deleted global
// afterwards: the captured reflection methods and `G` are locals, which is the
// trap that broke the first attempt at a full Chrome-order alignment.
func bootstrapNodeOnlyGlobalsJS() string {
	names := make([]string, 0, len(live904NodeOnlyGlobals))
	for name := range live904NodeOnlyGlobals {
		if liveWindowKeep[name] {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return "(function(){\nvar G=globalThis;var getNames=Object.getOwnPropertyNames;\n" +
		"var drop=" + jsStringArray(names) + ";\n" +
		"for (var i=0;i<drop.length;i++) { try { delete G[drop[i]] } catch (e) {} }\n" +
		"// undici attaches its own symbols; the declared getOwnPropertySymbols\n" +
		"// filter already hides those from the program.\n" +
		"void getNames;\n})();"
}

// liveWindowAlignOrder is the own-name order BOTH hosts align to: Chrome's
// captured list, then the fixture's own additions, sorted, at the end. The
// additions have to be in the order too, or each host leaves them wherever it
// happened to install them and the two lists differ at index 1.
func liveWindowAlignOrder() []string {
	return append(append([]string{}, chromeWindowOwnOrder...), liveWindowOrderExtras...)
}

// liveWindowOrderExtras are fixture globals that take a place in the ORDER on
// both hosts. Only KPSDK qualifies: Node's module plumbing (require, module,
// exports, __dirname, __filename) must survive deletion on the oracle side but
// does not exist in the Go realm at all, so putting it in the order would make
// the two lists differ in length.
// Measured: with the oracle-only module names in the ORDER too, the two hosts
// agree for the longest run (267,038 identical steps). Dropping them to just
// KPSDK makes Go's list correct in isolation but diverges from the oracle at
// step 86,024, because the two hosts then disagree about which names are
// unmovable. See remaining.md for the open question.
var liveWindowOrderExtras = liveWindowKeepNames()

// liveWindowKeepNames is the sorted don't-delete set, for the oracle's head.
func liveWindowKeepNames() []string {
	out := make([]string, 0, len(liveWindowKeep))
	for name := range liveWindowKeep {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
