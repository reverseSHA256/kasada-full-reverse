package main

// LIVE_FP_AUDIT=<names file>: summarise, on our realm before the program
// runs, every name the program reads on window / navigator / screen /
// document / performance / location / history / visualViewport /
// userAgentData / orientation / connection, in the same format as the no-CDP
// Chrome oracle script evidence/2026-10-27/oracle-audit.js, so the two can be
// diffed (fingerprint audit, 2026-10-27).

import (
	"fmt"
	"os"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveFPAudit(r *vm.LiveCoreRealm, namesPath string) (map[string]string, error) {
	raw, err := os.ReadFile(namesPath)
	if err != nil {
		return nil, err
	}
	names := strings.Fields(string(raw))
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	get := func(o vm.LiveValue, k string) vm.LiveValue {
		if o.Object == nil {
			return vm.LivePrimitive(vm.Undefined())
		}
		v, err := o.Object.Get(str(k))
		if err != nil {
			return vm.LivePrimitive(vm.Undefined())
		}
		return v
	}
	win := vm.LiveValue{Object: r.Global}
	nav, scr := get(win, "navigator"), get(win, "screen")
	roots := []struct {
		name string
		v    vm.LiveValue
	}{{"window", win}, {"navigator", nav}, {"screen", scr}, {"document", get(win, "document")},
		{"performance", get(win, "performance")}, {"location", get(win, "location")},
		{"history", get(win, "history")}, {"visualViewport", get(win, "visualViewport")},
		{"userAgentData", get(nav, "userAgentData")}, {"orientation", get(scr, "orientation")},
		{"connection", get(nav, "connection")}}
	toStringFn := get(vm.LiveValue{Object: r.ObjectPrototype}, "toString")
	tag := func(v vm.LiveValue) string {
		if c, ok := toStringFn.Object.(interface {
			Call(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
		}); ok {
			if out, err := c.Call(v, nil); err == nil && out.Object == nil {
				return out.Primitive.Str
			}
		}
		return "?"
	}
	summary := func(v vm.LiveValue) string {
		if v.Object == nil && v.Symbol == nil {
			p := v.Primitive
			switch p.Kind {
			case vm.KindNull:
				return "null"
			case vm.KindUndefined:
				return "und:undefined"
			case vm.KindString:
				s := p.Str
				if len(s) > 80 {
					s = s[:80]
				}
				return "s:" + s
			case vm.KindBoolean:
				return fmt.Sprintf("boo:%v", p.Bool)
			case vm.KindNumber:
				return "num:" + vm.String(fmt.Sprint(p.Num)).Str
			}
			return "?"
		}
		if v.Object == nil {
			return "sym"
		}
		if _, ok := v.Object.(interface {
			Call(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
		}); ok {
			name := get(v, "name")
			length := get(v, "length")
			return fmt.Sprintf("fn:%s:%v", name.Primitive.Str, length.Primitive.Num)
		}
		return "obj:" + tag(v)
	}
	out := map[string]string{}
	// Object.prototype.toString class names (Chrome: tag on the immediate
	// prototype; window has no own symbols).
	doc := get(win, "document")
	for _, p := range []struct {
		k string
		v vm.LiveValue
	}{{"window", win}, {"document", doc}, {"navigator", nav}, {"screen", scr}, {"crypto", get(win, "crypto")},
		{"performance", get(win, "performance")}, {"location", get(win, "location")}, {"history", get(win, "history")},
		{"body", get(doc, "body")}, {"head", get(doc, "head")}, {"html", get(doc, "documentElement")},
		{"bluetooth", get(nav, "bluetooth")}, {"storage", get(nav, "storage")}, {"userAgentData", get(nav, "userAgentData")},
		{"visualViewport", get(win, "visualViewport")}, {"localStorage", get(win, "localStorage")},
		{"orientation", get(scr, "orientation")}, {"connection", get(nav, "connection")}, {"plugins", get(nav, "plugins")},
		{"mimeTypes", get(nav, "mimeTypes")}, {"subtle", get(get(win, "crypto"), "subtle")},
		{"timing", get(get(win, "performance"), "timing")}, {"memory", get(get(win, "performance"), "memory")},
		{"clientInformation", get(win, "clientInformation")}} {
		if p.v.Object == nil {
			out["tag."+p.k] = "absent"
			continue
		}
		out["tag."+p.k] = tag(p.v)
	}
	if keys, err := r.Global.OrdinaryOwnKeys(); err == nil {
		n := 0
		for _, k := range keys {
			if k.Symbol != nil {
				n++
			}
		}
		out["windowOwnSymbols"] = fmt.Sprint(n)
	}
	for _, root := range roots {
		if root.v.Object == nil {
			continue
		}
		for _, n := range names {
			has, err := root.v.Object.Has(str(n))
			if err != nil || !has {
				continue
			}
			v, err := root.v.Object.Get(str(n))
			if err != nil {
				out[root.name+"."+n] = "E:" + err.Error()
				continue
			}
			out[root.name+"."+n] = summary(v)
		}
	}
	return out, nil
}
