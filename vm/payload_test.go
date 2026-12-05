package vm

import (
	"math"
	"os/exec"
	"strings"
	"testing"
)

// Values captured from original closures 5418 and 24560 in Chrome 155.
// Evidence: deep/browser-crypto-inputs/instrumented.json; p.js 940e451a….
func TestPayloadMatchesOriginal(t *testing.T) {
	for _, c := range []struct{ input, key, want string }{
		{"a", SnapshotXORKey, "a"}, {"abc", SnapshotXORKey, "aSP"},
		{"hello", SnapshotXORKey, "hT_U\v"}, {"abc", "xy", "a\x1b\x1b"},
		{"😀", SnapshotXORKey, "😱"}, {"😀", "xy", "🙹"},
	} {
		got, err := TransformPayloadText(c.input, c.key)
		if err != nil || got != c.want {
			t.Fatalf("transform %q: got %q, %v; want %q", c.input, got, err, c.want)
		}
	}
	if _, err := TransformPayloadText("", SnapshotXORKey); err == nil {
		t.Fatal("empty reduce must fail")
	}
	for _, c := range []struct {
		value any
		want  string
	}{
		{JSONObject{{"x", 1}}, "exNLG15TSw=="},
		{JSONObject{{"a", "abc"}, {"nested", []any{true, nil}}}, "exNSG15AV1tOQRlDXkhHRVYBDwI5QUpYXBxZTVlfbEQ="},
		{[]any{1, 2, 3}, "WwAfC0hRaw=="},
		{JSONObject{{"text", "é"}}, "exNHXBwWFAMPihcc"},
	} {
		got, err := EncodePayload(c.value, SnapshotXORKey)
		if err != nil || got != c.want {
			t.Fatalf("encode got %q, %v; want %q", got, err, c.want)
		}
	}
	if _, err := EncodePayload(JSONObject{{"text", "😀"}}, SnapshotXORKey); err == nil {
		t.Fatal("browser btoa must reject non-Latin-1 units")
	}
}

func TestSerializeJSONAgainstNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("reference Node unavailable")
	}
	value := JSONObject{{"z", "<>&\u2028\\u2029"}, {"10", "ten"}, {"2", "two"}, {"01", "leading"}, {"none", Undefined()}, {"arr", []any{Undefined(), math.Inf(1), math.Copysign(0, -1)}}, {"z", "😀\u2028\\u2029"}}
	got, err := SerializeJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	script := `var o={z:"<>&\u2028\\u2029","10":"ten","2":"two","01":"leading",none:undefined,arr:[undefined,Infinity,-0]};o.z="😀\u2028\\u2029";process.stdout.write(JSON.stringify(o));`
	b, err := exec.Command(node, "-e", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got != string(b) {
		t.Fatalf("Go=%q Node=%q", got, b)
	}
	s, err := SerializeJSON(JSONObject{{"s", UTF16String([]uint16{0xd800})}})
	if err != nil || !strings.Contains(s, `\ud800`) {
		t.Fatalf("unpaired surrogate: %q %v", s, err)
	}
}
