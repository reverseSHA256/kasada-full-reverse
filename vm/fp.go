package vm

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
)

// FPDocument is what the Kasada /fp 429 document carries (observed live on
// j-1.2.904, evidence/2026-10-19/live-e2e): the ips.js script URL whose query
// holds KP_UIDz (the client token also sent as x-kpsdk-ct), x-kpsdk-v and
// x-kpsdk-im, plus the "KPSDK:MC:" postMessage fields.
type FPDocument struct {
	IPSSrc                        string
	IPSPath                       string
	UID                           string
	Version                       string
	IM                            string
	MCFields                      []string
	InlineSource, BootstrapSource string
	Scripts                       []FPScriptElement
	// PageGlobals are globals the page's OWN inline scripts assign before the
	// Kasada bootstrap runs, in document order.
	//
	// The /fp document's first script is Akamai's marker,
	// `<script>bazadebezolkohpepadr="1464865414"</script>`, which creates a
	// window global. The Kasada program enumerates window own names and
	// reports the ones a clean iframe does not have, so a real browser's body
	// contains the row ["bazadebezolkohpepadr"] — twice — and ours did not,
	// because our realm never executes the page's inline scripts.
	//
	// Only the simplest possible form is recognised: a whole script whose text
	// is one `name = "literal"` or `name = number` assignment. Anything else is
	// left alone rather than half-interpreted; this is marker extraction, not a
	// JavaScript engine.
	PageGlobals []FPGlobal
}

type FPScriptElement struct{ Src, Text string }

// FPGlobal is one page-assigned global. Numeric records whether the literal
// was a number, because the program can read the VALUE as well as the name.
type FPGlobal struct {
	Name    string
	Value   string
	Numeric bool
}

var (
	fpScriptSrc    = regexp.MustCompile(`<script src="([^"]*ips\.js[^"]*)"`)
	fpPostMsg      = regexp.MustCompile(`postMessage\('KPSDK:MC:([^']*)'`)
	fpScripts      = regexp.MustCompile(`(?s)<script\b([^>]*)>(.*?)</script>`)
	fpSrcAttribute = regexp.MustCompile(`\bsrc=["']([^"']*)["']`)
	// One assignment, whole script, string or number literal.
	fpPageGlobal = regexp.MustCompile(
		`^\s*(?:var\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:"([^"\\]*)"|'([^'\\]*)'|(-?\d+(?:\.\d+)?))\s*;?\s*$`)
)

// ParseFPDocument extracts the ips.js URL parts and MC fields from the /fp HTML.
func ParseFPDocument(doc string) (FPDocument, error) {
	var fp FPDocument
	if p := fpPostMsg.FindStringSubmatch(doc); p != nil {
		fp.MCFields = strings.Split(p[1], ":")
	}
	for _, script := range fpScripts.FindAllStringSubmatch(doc, -1) {
		item := FPScriptElement{Text: script[2]}
		if src := fpSrcAttribute.FindStringSubmatch(script[1]); src != nil {
			item.Src = html.UnescapeString(src[1])
		}
		fp.Scripts = append(fp.Scripts, item)
		if item.Src == "" {
			if g := fpPageGlobal.FindStringSubmatch(item.Text); g != nil {
				value, numeric := g[2]+g[3], false
				if g[4] != "" {
					value, numeric = g[4], true
				}
				fp.PageGlobals = append(fp.PageGlobals, FPGlobal{
					Name: g[1], Value: value, Numeric: numeric})
			}
		}
		if i := strings.Index(item.Text, "KPSDK.scriptStart=KPSDK.now();"); i >= 0 {
			fp.InlineSource, fp.BootstrapSource = item.Text[i:], item.Text[:i]
		}
	}
	m := fpScriptSrc.FindStringSubmatch(doc)
	if m == nil {
		if fp.InlineSource != "" {
			return fp, nil
		}
		return fp, fmt.Errorf("fp document has no ips.js script tag")
	}
	fp.IPSSrc = html.UnescapeString(m[1])
	u, err := url.Parse(fp.IPSSrc)
	if err != nil {
		return fp, err
	}
	q := u.Query()
	fp.IPSPath = u.Path
	fp.UID = q.Get("KP_UIDz")
	fp.Version = q.Get("x-kpsdk-v")
	fp.IM = q.Get("x-kpsdk-im")
	if p := fpPostMsg.FindStringSubmatch(doc); p != nil {
		fp.MCFields = strings.Split(p[1], ":")
	}
	return fp, nil
}
