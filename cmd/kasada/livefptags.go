package main

import (
	"regexp"
	"strings"
)

type liveFPTag struct {
	name  string
	attrs map[string]string
}

var (
	liveFPAttr            = regexp.MustCompile(`([a-zA-Z-]+)\s*=\s*"([^"]*)"`)
	liveSimpleTagSelector = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// liveFPTopLevelTags lists the direct element children of <head> and <body>
// in the /fp markup (head...</head><body>...</body>). Raw-text elements
// (script, style, noscript) are skipped to their end tag, so script source
// containing '<' is never read as markup.
func liveFPTopLevelTags(markup string) (head, body []liveFPTag) {
	section := func(open, close string) string {
		i := strings.Index(markup, open)
		if i < 0 {
			return ""
		}
		i = strings.Index(markup[i:], ">") + i + 1
		j := strings.LastIndex(markup, close)
		if j < i {
			return ""
		}
		return markup[i:j]
	}
	scan := func(text string) []liveFPTag {
		out := []liveFPTag{}
		for i := 0; i < len(text); {
			lt := strings.IndexByte(text[i:], '<')
			if lt < 0 {
				break
			}
			i += lt
			if i+1 >= len(text) || text[i+1] == '/' || text[i+1] == '!' {
				i++
				continue
			}
			end := strings.IndexByte(text[i:], '>')
			if end < 0 {
				break
			}
			raw := text[i+1 : i+end]
			name := strings.ToLower(strings.Fields(strings.TrimSuffix(raw, "/") + " ")[0])
			tag := liveFPTag{name: name, attrs: map[string]string{}}
			for _, m := range liveFPAttr.FindAllStringSubmatch(raw, -1) {
				if m[1] == "src" || m[1] == "type" || m[1] == "id" {
					tag.attrs[m[1]] = m[2]
				}
			}
			out = append(out, tag)
			i += end + 1
			// Skip this element's content to its end tag (top level only).
			if !strings.HasSuffix(raw, "/") && name != "img" && name != "br" && name != "meta" && name != "link" {
				closing := "</" + name
				k := liveASCIIIndexFold(text[i:], closing)
				if k < 0 {
					break
				}
				i += k
				gt := strings.IndexByte(text[i:], '>')
				if gt < 0 {
					break
				}
				i += gt + 1
			}
		}
		return out
	}
	return scan(section("<head", "</head>")), scan(section("<body", "</body>"))
}

// liveASCIIIndexFold returns the byte offset of needle in text ignoring ASCII
// case, as an index into text ITSELF. needle must already be ASCII lowercase.
//
// strings.Index(strings.ToLower(text), needle) cannot be used for that, which
// is the bug this replaced: strings.ToLower is not length-preserving, so its
// index does not address text. U+023E lowercases from 2 bytes to 3, and the
// live sso /fp inline challenge uses that rune in its obfuscation alphabet 895
// times, so lowering the 635,643-byte document grew it by 895 bytes and the
// end-tag offset ran off the end ("slice bounds out of range
// [636096:635441]", 1 solve in 67 on 2026-10-30). Tag names are ASCII, so
// folding only ASCII keeps every offset exact. It also stops copying the whole
// remaining document on every tag.
func liveASCIIIndexFold(text, needle string) int {
	if needle == "" {
		return 0
	}
	lower := needle[0]
	upper := lower
	if lower >= 'a' && lower <= 'z' {
		upper = lower - ('a' - 'A')
	}
	for i := 0; i+len(needle) <= len(text); i++ {
		if c := text[i]; c != lower && c != upper {
			continue
		}
		if liveASCIIEqualFold(text[i:i+len(needle)], needle) {
			return i
		}
	}
	return -1
}

// liveASCIIEqualFold compares got against an already ASCII-lowercase string.
func liveASCIIEqualFold(got, lower string) bool {
	for i := 0; i < len(got); i++ {
		c := got[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}
