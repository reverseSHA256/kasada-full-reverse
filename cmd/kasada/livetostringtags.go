package main

// Chrome class names for host objects (no-CDP oracle in a cross-site frame,
// evidence/2026-10-27/tags-chrome): Object.prototype.toString gives
// "[object Navigator]" etc., the tag living on the object's immediate
// prototype, and window carries NO own symbol. Our fixtures answered
// "[object Object]" for 22 of 24 objects and window "[object global]" with
// Node's own tag symbol (fingerprint audit, 2026-10-27).

import (
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveChromeTags = []struct{ path, tag string }{
	{"window", "Window"}, {"document", "HTMLDocument"}, {"navigator", "Navigator"},
	{"screen", "Screen"}, {"crypto", "Crypto"}, {"performance", "Performance"},
	{"location", "Location"}, {"history", "History"},
	{"navigator.bluetooth", "Bluetooth"}, {"navigator.storage", "StorageManager"},
	{"navigator.userAgentData", "NavigatorUAData"}, {"visualViewport", "VisualViewport"},
	{"localStorage", "Storage"}, {"screen.orientation", "ScreenOrientation"},
	{"navigator.connection", "NetworkInformation"}, {"navigator.plugins", "PluginArray"},
	{"navigator.mimeTypes", "MimeTypeArray"}, {"crypto.subtle", "SubtleCrypto"},
	{"performance.timing", "PerformanceTiming"}, {"performance.memory", "MemoryInfo"},
}

func installLiveChromeToStringTags(r *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	_, _ = r.Global.Delete(vm.LiveToStringTagKey())
	type protoObject interface {
		GetPrototypeOf() (vm.LiveValue, error)
		SetPrototypeOf(vm.LiveValue) (bool, error)
	}
	for _, entry := range liveChromeTags {
		target := vm.LiveValue{Object: r.Global}
		if entry.path != "window" {
			for _, part := range splitDot(entry.path) {
				if target.Object == nil {
					break
				}
				next, err := target.Object.Get(str(part))
				if err != nil {
					target = vm.LiveValue{}
					break
				}
				target = next
			}
		}
		if target.Object == nil {
			continue
		}
		object, ok := target.Object.(protoObject)
		if !ok {
			continue
		}
		proto, err := object.GetPrototypeOf()
		if err != nil {
			continue
		}
		var holder vm.LiveOwnPropertyObject
		if p, ok := proto.Object.(vm.LiveOwnPropertyObject); ok && proto.Object != vm.LiveObject(r.ObjectPrototype) {
			holder = p
		} else {
			fresh, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return err
			}
			if _, err = object.SetPrototypeOf(vm.LiveValue{Object: fresh}); err != nil {
				return err
			}
			holder = fresh
		}
		if _, has, _ := holder.OwnProperty(vm.LiveToStringTagKey()); has {
			continue
		}
		if _, err = holder.DefineOwnProperty(vm.LiveToStringTagKey(), vm.LiveProperty{Value: str(entry.tag), Configurable: true}); err != nil {
			return err
		}
	}
	return nil
}

func splitDot(s string) []string {
	out, start := []string{}, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// liveHTMLElementClass is Chrome's interface name for a tag (HTML spec
// element-to-interface table; unknown names are HTMLUnknownElement).
func liveHTMLElementClass(tag string) string {
	classes := map[string]string{"html": "HTMLHtmlElement", "head": "HTMLHeadElement", "body": "HTMLBodyElement",
		"div": "HTMLDivElement", "span": "HTMLSpanElement", "canvas": "HTMLCanvasElement", "iframe": "HTMLIFrameElement",
		"input": "HTMLInputElement", "a": "HTMLAnchorElement", "img": "HTMLImageElement", "video": "HTMLVideoElement",
		"audio": "HTMLAudioElement", "script": "HTMLScriptElement", "style": "HTMLStyleElement", "p": "HTMLParagraphElement",
		"button": "HTMLButtonElement", "form": "HTMLFormElement", "select": "HTMLSelectElement", "option": "HTMLOptionElement",
		"textarea": "HTMLTextAreaElement", "ul": "HTMLUListElement", "ol": "HTMLOListElement", "li": "HTMLLIElement",
		"table": "HTMLTableElement", "link": "HTMLLinkElement", "meta": "HTMLMetaElement", "title": "HTMLTitleElement",
		"object": "HTMLObjectElement", "embed": "HTMLEmbedElement", "source": "HTMLSourceElement", "label": "HTMLLabelElement",
		"br": "HTMLBRElement", "hr": "HTMLHRElement", "pre": "HTMLPreElement", "slot": "HTMLSlotElement",
		"template": "HTMLTemplateElement", "dialog": "HTMLDialogElement", "details": "HTMLDetailsElement",
		"noscript": "HTMLElement", "section": "HTMLElement", "article": "HTMLElement", "nav": "HTMLElement",
		"header": "HTMLElement", "footer": "HTMLElement", "main": "HTMLElement", "b": "HTMLElement", "i": "HTMLElement",
		"svg": "SVGSVGElement"}
	if c, ok := classes[strings.ToLower(tag)]; ok {
		return c
	}
	return "HTMLUnknownElement"
}
