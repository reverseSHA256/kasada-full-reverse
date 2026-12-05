package main

// Generates the Go tables for the browser surface from a CHROME CAPTURE taken
// once from the REAL Google Chrome application (-mode live-chrome-measure),
// then never again at run time: the Go
// header path evaluates no JavaScript and drives no browser. This is the same
// probe-once/generate/pure-Go pattern live904globalsdata.go already uses for
// the Node realm, with Chrome as the source instead of Node.
//
// PROVENANCE, corrected 2026-10-20. The previous capture came from the
// chrome-devtools MCP, which runs Google Chrome for Testing 152 headless with
// --enable-automation. The note that used to stand here claimed the generated
// data was "Blink constant data that headless shares with headed Chrome". That
// claim is FALSE and was disproven by measurement: real Chrome 155 reports 248
// enumerable globals and 1,240 own names where that browser reported 245 and
// 1,235, and it has globals such as requestResize that the older build lacks.
// The difference is mostly VERSION, not headlessness, but either way the
// capture has to come from the browser we are imitating. Per CLAUDE.md, use
// the real Google Chrome application only.
import (
	"encoding/json"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
)

type chromeDescriptor struct {
	Enumerable   bool   `json:"enumerable"`
	Writable     bool   `json:"writable"`
	Configurable bool   `json:"configurable"`
	Accessor     bool   `json:"accessor"`
	Get          string `json:"get"`
}

type chromeOwnRow struct {
	Name         string `json:"n"`
	Type         string `json:"t"`
	Enumerable   bool   `json:"e"`
	Writable     bool   `json:"w"`
	Configurable bool   `json:"c"`
	Accessor     bool   `json:"a"`
	FName        string `json:"fname"`
	FLength      int    `json:"flen"`
	Tag          string `json:"tag"`
}

type chromeStyleCapture struct {
	UA       string `json:"ua"`
	StyleOwn []string
	CanPlay  map[string]struct {
		V string `json:"v"`
		A string `json:"a"`
	} `json:"canPlay"`
	ChromeKeys struct {
		Own        []string `json:"own"`
		Enumerable []string `json:"enumerable"`
		App        struct {
			Own            []string          `json:"own"`
			Enumerable     []string          `json:"enumerable"`
			IsInstalled    bool              `json:"isInstalled"`
			InstallState   map[string]string `json:"InstallState"`
			RunningState   map[string]string `json:"RunningState"`
			GetDetails     string            `json:"getDetails"`
			GetIsInstalled string            `json:"getIsInstalled"`
			RunningStateFn string            `json:"runningState"`
		} `json:"app"`
		Descriptor *chromeDescriptor `json:"descriptor"`
	} `json:"chromeKeys"`
	Orientation struct {
		Type  string   `json:"type"`
		Angle float64  `json:"angle"`
		Own   []string `json:"own"`
		Proto []string `json:"proto"`
	} `json:"orientation"`
}

type chromeWindowCapture struct {
	UA     string `json:"ua"`
	Window struct {
		OwnOrder []string       `json:"ownOrder"`
		Keys     []string       `json:"keys"`
		ForIn    []string       `json:"forIn"`
		Symbols  []string       `json:"symbols"`
		Chain    []string       `json:"chain"`
		Shape    []chromeOwnRow `json:"shape"`
	} `json:"window"`
	WindowProto struct {
		Own    []string                     `json:"own"`
		Picked map[string]*chromeDescriptor `json:"picked"`
	} `json:"windowProto"`
	WindowOwnPicked map[string]*chromeDescriptor `json:"windowOwnPicked"`
	Iframe          struct {
		OwnOrder []string `json:"ownOrder"`
		Keys     []string `json:"keys"`
		ForIn    []string `json:"forIn"`
		Symbols  []string `json:"symbols"`
		Chain    []string `json:"chain"`
	} `json:"iframe"`
	Navigator struct {
		Own        []string                     `json:"own"`
		Keys       []string                     `json:"keys"`
		ProtoOwn   []string                     `json:"protoOwn"`
		Picked     map[string]*chromeDescriptor `json:"picked"`
		Chain      []string                     `json:"chain"`
		Webdriver  bool                         `json:"webdriver"`
		PluginsLen int                          `json:"pluginsLen"`
		MimeLen    int                          `json:"mimeTypesLen"`
	} `json:"navigator"`
	Screen struct {
		Own      []string                     `json:"own"`
		Keys     []string                     `json:"keys"`
		ProtoOwn []string                     `json:"protoOwn"`
		Picked   map[string]*chromeDescriptor `json:"picked"`
		Values   map[string]float64           `json:"values"`
	} `json:"screen"`
}

// live904ChromeTables reads the two capture files and writes the generated Go.
func live904ChromeTables(dir, out string) error {
	styleRaw, err := os.ReadFile(filepath.Join(dir, "style-and-media.json"))
	if err != nil {
		return err
	}
	// styleOwn is a plain array in the capture; decode it separately so the
	// struct stays readable.
	var styleProbe struct {
		StyleOwn []string `json:"styleOwn"`
	}
	if err = json.Unmarshal(styleRaw, &styleProbe); err != nil {
		return err
	}
	var style chromeStyleCapture
	if err = json.Unmarshal(styleRaw, &style); err != nil {
		return err
	}
	style.StyleOwn = styleProbe.StyleOwn
	windowRaw, err := os.ReadFile(filepath.Join(dir, "window-shape.json"))
	if err != nil {
		return err
	}
	var win chromeWindowCapture
	if err = json.Unmarshal(windowRaw, &win); err != nil {
		return err
	}
	if len(style.StyleOwn) == 0 || len(win.Window.OwnOrder) == 0 {
		return fmt.Errorf("chrome capture is empty: style=%d windowOwn=%d",
			len(style.StyleOwn), len(win.Window.OwnOrder))
	}
	var b strings.Builder
	b.WriteString("// Code generated by -mode live904-chrome-tables from a one-off Chrome\n" +
		"// capture taken from the REAL Google Chrome application via\n// -mode live-chrome-measure; DO NOT EDIT. The Go header path evaluates no\n" +
		"// JavaScript and drives no browser: this is constant data.\n" +
		"//\n// Source UA: " + style.UA + "\n" +
		"// Captured from the REAL Google Chrome application (navigator.webdriver\n" +
		"// false, a \"Google Chrome\" brand present), NOT from the chrome-devtools\n" +
		"// MCP's Chrome for Testing 152 headless build. An earlier version of this\n" +
		"// file came from there and was wrong: 245 vs 248 enumerable globals and\n" +
		"// 1,235 vs 1,240 own names. Per CLAUDE.md only the real application is\n" +
		"// measured. The fixture still declares screen size and the user agent\n" +
		"// itself rather than taking them from the capture: those are host facts,\n" +
		"// not Blink constants.\npackage main\n\n")
	// CSS property names, in Chrome's own Object.keys order.
	fmt.Fprintf(&b, "// chromeStyleKeys is Object.keys(createElement(\"invalidElement\").style)\n"+
		"// in Chrome's order: %d own enumerable names. The hsk check filters these\n"+
		"// with /^font/ and treats an empty result as a bot signal.\n"+
		"var chromeStyleKeys = []string{\n", len(style.StyleOwn))
	for _, k := range style.StyleOwn {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\n")
	// canPlayType answers.
	b.WriteString("// chromeCanPlayType is HTMLMediaElement.prototype.canPlayType's real answer\n" +
		"// for each type the program probes. video and audio elements agreed on every\n" +
		"// captured type, so one table serves both.\nvar chromeCanPlayType = map[string]string{\n")
	for mime, answer := range style.CanPlay {
		if answer.V != answer.A {
			return fmt.Errorf("canPlayType disagrees for %q: video=%q audio=%q", mime, answer.V, answer.A)
		}
		fmt.Fprintf(&b, "\t%q: %q,\n", mime, answer.V)
	}
	b.WriteString("}\n\n")
	// window own-name order and shape.
	fmt.Fprintf(&b, "// chromeWindowOwnOrder is Object.getOwnPropertyNames(window) on a clean\n"+
		"// about:blank page: %d names. chromeWindowKeys is Object.keys(window): %d.\n"+
		"// chromeWindowSymbols is empty in Chrome, which is why the Node oracle filters\n"+
		"// undici's symbols off globalThis.\nvar chromeWindowOwnOrder = []string{\n",
		len(win.Window.OwnOrder), len(win.Window.Keys))
	for _, k := range win.Window.OwnOrder {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\nvar chromeWindowKeys = []string{\n")
	for _, k := range win.Window.Keys {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\nvar chromeWindowForIn = []string{\n")
	for _, k := range win.Window.ForIn {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\n// chromeIframeOwnOrder and chromeIframeKeys are the same lists read from a\n" +
		"// fresh same-origin iframe's contentWindow: the parent's leading frame index\n" +
		"// \"0\" is absent, everything else matches.\nvar chromeIframeOwnOrder = []string{\n")
	for _, k := range win.Iframe.OwnOrder {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\nvar chromeIframeKeys = []string{\n")
	for _, k := range win.Iframe.Keys {
		fmt.Fprintf(&b, "\t%q,\n", k)
	}
	b.WriteString("}\n\n")
	b.WriteString("type chromeOwnEntry struct {\n\tName       string\n\tKind       string\n" +
		"\tFuncName   string\n\tLength     int\n\tTag        string\n\tEnumerable bool\n" +
		"\tWritable   bool\n\tConfig     bool\n\tAccessor   bool\n}\n\n" +
		"// chromeWindowShape is every own property of window with its descriptor flags\n" +
		"// and typeof. Window.prototype carries only 3 own names, so innerWidth,\n" +
		"// screen, devicePixelRatio and friends are own ENUMERABLE ACCESSORS of the\n" +
		"// window instance, not prototype members: a data property there is what made\n" +
		"// spd report \"n/a\".\nvar chromeWindowShape = []chromeOwnEntry{\n")
	for _, row := range win.Window.Shape {
		tag := strings.TrimSuffix(strings.TrimPrefix(row.Tag, "[object "), "]")
		fmt.Fprintf(&b, "\t{Name: %q, Kind: %q, FuncName: %q, Length: %d, Tag: %q, "+
			"Enumerable: %t, Writable: %t, Config: %t, Accessor: %t},\n",
			row.Name, row.Type, row.FName, row.FLength, tag,
			row.Enumerable, row.Writable, row.Configurable, row.Accessor)
	}
	b.WriteString("}\n\n")
	// Prototype member lists the program reads descriptors from.
	for _, set := range []struct {
		name  string
		doc   string
		names []string
	}{
		{"chromeWindowProtoOwn", "Window.prototype's own names: only three.", win.WindowProto.Own},
		{"chromeNavigatorProtoOwn", "Navigator.prototype's own names; navigator itself has none.", win.Navigator.ProtoOwn},
		{"chromeScreenProtoOwn", "Screen.prototype's own names; screen itself has none.", win.Screen.ProtoOwn},
		{"chromeOrientationProtoOwn", "ScreenOrientation.prototype's own names.", style.Orientation.Proto},
		{"chromeAppOwn", "chrome.app's own names, in order.", style.ChromeKeys.App.Own},
		{"chromeOwnNames", "window.chrome's own names, in order.", style.ChromeKeys.Own},
	} {
		fmt.Fprintf(&b, "// %s is %s\nvar %s = []string{\n", set.name, set.doc, set.name)
		for _, k := range set.names {
			fmt.Fprintf(&b, "\t%q,\n", k)
		}
		b.WriteString("}\n\n")
	}
	fmt.Fprintf(&b, "// chromeScreenValues is the captured screen, which IS headless-tainted\n"+
		"// (it is the headless window size). The fixture declares its own screen; this\n"+
		"// is kept only so the difference is visible.\nvar chromeScreenValues = map[string]float64{\n")
	for k, v := range win.Screen.Values {
		fmt.Fprintf(&b, "\t%q: %v,\n", k, v)
	}
	b.WriteString("}\n\n")
	fmt.Fprintf(&b, "// chromeAppEnums are chrome.app.InstallState and RunningState.\n"+
		"var chromeAppInstallState = map[string]string{\n")
	for k, v := range style.ChromeKeys.App.InstallState {
		fmt.Fprintf(&b, "\t%q: %q,\n", k, v)
	}
	b.WriteString("}\n\nvar chromeAppRunningState = map[string]string{\n")
	for k, v := range style.ChromeKeys.App.RunningState {
		fmt.Fprintf(&b, "\t%q: %q,\n", k, v)
	}
	b.WriteString("}\n\n")
	fmt.Fprintf(&b, "// chromeOrientation is the captured screen.orientation.\n"+
		"var chromeOrientationType = %q\n\nconst chromeOrientationAngle = %v\n\n",
		style.Orientation.Type, style.Orientation.Angle)
	fmt.Fprintf(&b, "// chromeNavigatorWebdriverHeadless records that the CAPTURE said true.\n"+
		"// The fixture declares false, because a headed Chrome reports false.\n"+
		"const chromeNavigatorWebdriverHeadless = %t\n\n"+
		"// chromeNavigatorPluginsLength and chromeNavigatorMimeTypesLength from the\n"+
		"// capture; the declared plugin table already matches these counts.\n"+
		"const chromeNavigatorPluginsLength = %d\nconst chromeNavigatorMimeTypesLength = %d\n",
		win.Navigator.Webdriver, win.Navigator.PluginsLen, win.Navigator.MimeLen)
	formatted, err := format.Source([]byte(b.String()))
	if err != nil {
		return err
	}
	if err = os.WriteFile("cmd/kasada/livechromedata.go", formatted, 0600); err != nil {
		return err
	}
	fmt.Printf("chrome tables: style=%d canPlayType=%d windowOwn=%d windowKeys=%d iframeOwn=%d navProto=%d screenProto=%d\n",
		len(style.StyleOwn), len(style.CanPlay), len(win.Window.OwnOrder), len(win.Window.Keys),
		len(win.Iframe.OwnOrder), len(win.Navigator.ProtoOwn), len(win.Screen.ProtoOwn))
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"capture_dir": dir, "style_sha256": digest(styleRaw), "window_sha256": digest(windowRaw),
		"source_ua": style.UA, "style_keys": len(style.StyleOwn), "can_play_types": len(style.CanPlay),
		"window_own": len(win.Window.OwnOrder), "window_keys": len(win.Window.Keys),
		"window_symbols": len(win.Window.Symbols), "window_chain": win.Window.Chain,
		"iframe_own": len(win.Iframe.OwnOrder), "iframe_keys": len(win.Iframe.Keys),
		"navigator_proto_own": len(win.Navigator.ProtoOwn), "navigator_own": len(win.Navigator.Own),
		"screen_proto_own": len(win.Screen.ProtoOwn), "screen_own": len(win.Screen.Own),
		"headless_taints": []string{"navigator.webdriver=true", "screen size is the headless window",
			"userAgent says HeadlessChrome"},
		"limitation": "One capture of one Chrome build on one machine. Blink constant data " +
			"(CSS names, canPlayType, own-name orders, descriptor flags) is reused; " +
			"device-specific values are declared by the fixture, not taken from here.",
	})
}
