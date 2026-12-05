package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestLiveFPTopLevelTags(t *testing.T) {
	markup := `<head><script >a="1"</script><script type="text/javascript" src="https://x/akam"  defer></script></head><body><script>if(a<b){x="</div>"}</script><noscript><img src="p" style="v" /></noscript></body>`
	head, body := liveFPTopLevelTags(markup)
	if len(head) != 2 || head[1].attrs["src"] != "https://x/akam" || len(body) != 2 || body[1].name != "noscript" {
		t.Fatalf("head %+v body %+v", head, body)
	}
}

// A rune whose lowercase is LONGER used to crash the scan. liveFPTopLevelTags
// searched strings.ToLower(text[i:]) for the end tag and applied that index to
// the ORIGINAL text. strings.ToLower is not length-preserving: U+023E "\u023e"
// lowercases to U+2C7E, 2 bytes to 3. The live sso /fp inline challenge uses
// that rune in its obfuscation alphabet 895 times, so lowering the 635,643-byte
// document grew it by 895 bytes and i ran off the end:
// "slice bounds out of range [636096:635441]" (1 solve in 67, 2026-10-30).
func TestLiveFPTopLevelTagsSurvivesLongerLowercaseInSkippedContent(t *testing.T) {
	// 20 of them drift further than len("</script"), and the element ends the
	// section, so nothing after it absorbs the overshoot.
	drift := strings.Repeat("\u023e", 20)
	head, body := liveFPTopLevelTags(
		"<head><script>var s = \"" + drift + "\";</script></head>" +
			"<body><div>" + drift + "</div></body>")
	if got := tagNames(head); !reflect.DeepEqual(got, []string{"script"}) {
		t.Errorf("head = %v, want [script]", got)
	}
	if got := tagNames(body); !reflect.DeepEqual(got, []string{"div"}) {
		t.Errorf("body = %v, want [div]", got)
	}
}

// The end-tag search stays case-insensitive, which is why ToLower was there.
func TestLiveFPTopLevelTagsEndTagIsCaseInsensitive(t *testing.T) {
	head, _ := liveFPTopLevelTags("<head><script>x<y</SCRIPT><meta id=\"m\"></head><body></body>")
	if got := tagNames(head); !reflect.DeepEqual(got, []string{"script", "meta"}) {
		t.Fatalf("head = %v, want [script meta]", got)
	}
}

func tagNames(tags []liveFPTag) []string {
	names := []string{}
	for _, tag := range tags {
		names = append(names, tag.name)
	}
	return names
}

func TestLiveASCIIIndexFold(t *testing.T) {
	for _, tc := range []struct {
		text, needle string
		want         int
	}{
		{"abc</SCRIPT>", "</script", 3},
		{"abc</script>", "</script", 3},
		{"abc</ScRiPt>", "</script", 3},
		{"no end tag here", "</script", -1},
		{"", "</script", -1},
		{"anything", "", 0},
		{"</script", "</script", 0},
		// The offset must address the ORIGINAL text, whatever precedes it.
		{"ȾȾ</SCRIPT>", "</script", 4},
		{"İKȾ</script>", "</script", 5}, // 2 + 1 + 2 bytes
		// Short tail: no read past the end.
		{"</scrip", "</script", -1},
	} {
		if got := liveASCIIIndexFold(tc.text, tc.needle); got != tc.want {
			t.Errorf("liveASCIIIndexFold(%q, %q) = %d, want %d", tc.text, tc.needle, got, tc.want)
		}
	}
}

// liveASCIIIndexFold's offsets must address the original bytes exactly: the
// index it returns is used to slice the caller's text, so a drifting result
// reads the wrong bytes rather than failing loudly.
func TestLiveASCIIIndexFoldOffsetAddressesOriginalBytes(t *testing.T) {
	text := strings.Repeat("Ⱦ", 300) + "</SCRIPT>tail"
	k := liveASCIIIndexFold(text, "</script")
	if k < 0 {
		t.Fatal("end tag not found")
	}
	if got := text[k : k+len("</SCRIPT>")]; got != "</SCRIPT>" {
		t.Fatalf("text[%d:] = %q, want %q", k, got, "</SCRIPT>")
	}
}
