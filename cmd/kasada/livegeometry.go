package main

// Element geometry probes.
//
// Field `e` is a character-width fingerprint: the program creates an
// <input type=button>, sets style.all=revert, style.fontSize=100px and
// style.margin=-9999px, appends it, then for each of a long list of characters
// sets element.value and reads clientWidth + "x" + clientHeight.
//
// The fixture's elements had NO clientWidth or clientHeight at all, so every
// read was undefined and field `e` collected
// "undefinedxundefined:undefinedxundefined" 289 times — the single largest
// block of useless content left in the envelope (§1.0).
//
// This records what each read is measuring, so the probe set can be replayed in
// a real browser and the answers measured rather than invented, which is the
// pattern that worked for the fonts, the audio decode, the OPFS timing and the
// canvas pixels.
import (
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveGeometryProbeKey identifies what a geometry read is measuring: the
// element, the styling that affects layout, and the text it contains.
type liveGeometryProbeKey struct {
	Tag      string `json:"tag"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	FontSize string `json:"fontSize"`
	All      string `json:"all"`
	// cssText and innerText also change layout: field `fs` sets style.cssText
	// on a div and reads offsetHeight, and sets innerText before reading the
	// computed font-size. Without them two different probes share a key.
	CSSText   string `json:"cssText"`
	InnerText string `json:"innerText"`
}

// liveGeometryProbe reads the probe key off the element without coercing
// anything, so observation cannot change the run.
func liveGeometryProbe(e vm.LiveObject, tag string, str func(string) vm.LiveValue) liveGeometryProbeKey {
	text := func(key string) string {
		v, err := e.Get(str(key))
		if err != nil || v.Object != nil || v.Primitive.Kind != vm.KindString {
			return ""
		}
		return v.Primitive.Str
	}
	key := liveGeometryProbeKey{Tag: tag, Type: text("type"), Value: text("value"),
		InnerText: text("innerText")}
	if style, err := e.Get(str("style")); err == nil && style.Object != nil {
		styled := func(name string) string {
			v, err := style.Object.Get(str(name))
			if err != nil || v.Object != nil || v.Primitive.Kind != vm.KindString {
				return ""
			}
			return v.Primitive.Str
		}
		key.FontSize = styled("fontSize")
		key.All = styled("all")
		key.CSSText = styled("cssText")
	}
	return key
}

// liveGeometryProbes accumulates every distinct probe, in first-seen order, so
// the replay covers exactly what the program asked for and nothing invented.
var (
	liveGeometryProbes []liveGeometryProbeKey
	liveGeometrySeen   = map[string]bool{}
)

func (k liveGeometryProbeKey) id() string {
	return k.Tag + "|" + k.Type + "|" + k.FontSize + "|" + k.All + "|" +
		k.CSSText + "|" + k.InnerText + "|" + k.Value
}

func liveGeometryRecord(property string, key liveGeometryProbeKey) {
	id := property + "|" + key.id()
	if liveGeometrySeen[id] {
		return
	}
	liveGeometrySeen[id] = true
	if !liveGeometrySeen[key.id()] {
		liveGeometrySeen[key.id()] = true
		liveGeometryProbes = append(liveGeometryProbes, key)
	}
}

// liveGeometryMeasured returns a measured dimension for a probe, when one has
// been captured. Nothing is answered until it is measured: an invented width is
// a fabricated fingerprint, and an unanswered read stays visible as undefined.
func liveGeometryMeasured(property string, key liveGeometryProbeKey) (float64, bool) {
	row, ok := liveGeometryTable[key.id()]
	if !ok {
		return 0, false
	}
	// The body row (0x18) was measured on sso, whose /fp body shows a line of
	// text. Twitch's holds only scripts and Chrome reports 0 (decrypted real
	// body, 2026-10-27). Height follows whether the served body renders text.
	if key.Tag == "body" && !liveFPBodyHasText() {
		row = [4]float64{row[0], 0, row[2], 0}
	}
	switch property {
	case "clientWidth":
		return row[0], true
	case "clientHeight":
		return row[1], true
	case "offsetWidth":
		return row[2], true
	}
	return row[3], true
}

// liveGeometryReport is what the run prints: how many distinct probes were
// seen and how many are answered by measurement.
func liveGeometryReport() map[string]any {
	answered := 0
	for _, probe := range liveGeometryProbes {
		if _, ok := liveGeometryTable[probe.id()]; ok {
			answered++
		}
	}
	samples := make([]string, 0, 8)
	for i, probe := range liveGeometryProbes {
		if i >= 8 {
			break
		}
		samples = append(samples, strconv.Quote(probe.Value)+" @"+probe.FontSize)
	}
	sort.Strings(samples)
	return map[string]any{"distinct_probes": len(liveGeometryProbes),
		"answered_by_measurement": answered, "samples": samples,
		"limitation": "A probe with no measurement reads undefined, exactly as before, so a " +
			"missing measurement stays visible instead of becoming an invented width."}
}

// liveGeometryProbeList exports the recorded probes so the collector can replay
// exactly what the program asked for.
func liveGeometryProbeList() []liveGeometryProbeKey { return liveGeometryProbes }

// liveGeometryTableJS renders the measured geometry for the oracle fixture, so
// both hosts answer from one measurement.
func liveGeometryTableJS() string {
	keys := make([]string, 0, len(liveGeometryTable))
	for key := range liveGeometryTable {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		row := liveGeometryTable[key]
		parts = append(parts, strconv.Quote(key)+":["+
			strconv.FormatFloat(row[0], 'g', -1, 64)+","+
			strconv.FormatFloat(row[1], 'g', -1, 64)+","+
			strconv.FormatFloat(row[2], 'g', -1, 64)+","+
			strconv.FormatFloat(row[3], 'g', -1, 64)+"]")
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// liveComputedStyleFor returns a measured computed property for an element
// probe. getComputedStyle(...).getPropertyValue returned "" for everything,
// which made parseFloat produce NaN in field `fs`. An unmeasured property
// still returns "", exactly as before, so a gap stays visible.
func liveComputedStyleFor(key liveGeometryProbeKey, property string) (string, bool) {
	row, ok := liveComputedStyleTable[key.id()]
	if !ok {
		return "", false
	}
	value, ok := row[property]
	return value, ok
}

// liveComputedStyleJS renders the computed-style table for the oracle fixture.
func liveComputedStyleJS() string {
	keys := make([]string, 0, len(liveComputedStyleTable))
	for key := range liveComputedStyleTable {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		row := liveComputedStyleTable[key]
		names := make([]string, 0, len(row))
		for name := range row {
			names = append(names, name)
		}
		sort.Strings(names)
		inner := make([]string, 0, len(names))
		for _, name := range names {
			inner = append(inner, strconv.Quote(name)+":"+strconv.Quote(row[name]))
		}
		parts = append(parts, strconv.Quote(key)+":{"+strings.Join(inner, ",")+"}")
	}
	return "{" + strings.Join(parts, ",") + "}"
}

var liveFPScriptBlock = regexp.MustCompile(`(?is)<script\b.*?</script>|<style\b.*?</style>|<[^>]*>`)

// liveFPBodyHasText reports whether the served /fp document's body renders
// any text once scripts, styles and tags are removed.
// liveFPBodyHasTextMemo caches the answer per session: it is a regexp
// replace plus unescape over the whole /fp markup (575 KB when sso inlines the
// challenge), and it ran on every body geometry read.
var liveFPBodyHasTextMemo struct {
	session *liveFPSessionInput
	markup  string
	value   bool
}

func liveFPBodyHasText() bool {
	if liveFPSession == nil {
		return true
	}
	m := &liveFPBodyHasTextMemo
	if m.session != liveFPSession || m.markup != liveFPSession.InnerHTML {
		m.session, m.markup = liveFPSession, liveFPSession.InnerHTML
		m.value = strings.TrimSpace(html.UnescapeString(liveFPScriptBlock.ReplaceAllString(liveFPSession.InnerHTML, ""))) != ""
	}
	return m.value
}
