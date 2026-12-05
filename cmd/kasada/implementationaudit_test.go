package main

import (
	"strings"
	"testing"
)

func TestNativeAuditRejectsFalseSuccess(t *testing.T) {
	sha := strings.Repeat("a", 64)
	code := []byte("// program=vm-effects.test sha256=" + sha + "\n// function body\n")
	log := []byte("INFO AuditLiveEffects.java> functions=4647 matched=178 decompiled=178\n")
	if _, err := validateNativeAudit(sha, code, log); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		code, log []byte
	}{
		{"missing-output", nil, log},
		{"wrong-binary", []byte(strings.Replace(string(code), sha, strings.Repeat("b", 64), 1)), log},
		{"post-script-failed", code, []byte("Post-analysis succeeded; Import succeeded")},
		{"no-selection", code, []byte("functions=4647 matched=0 decompiled=0")},
		{"incomplete-selection", code, []byte("functions=4647 matched=178 decompiled=177")},
		{"inconsistent-total", code, []byte("functions=177 matched=178 decompiled=178")},
		{"duplicate-completion", code, append(append([]byte{}, log...), log...)},
		{"unavailable-function", append(append([]byte{}, code...), []byte("// unavailable: timed out")...), log},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := validateNativeAudit(sha, c.code, c.log); err == nil {
				t.Fatal("accepted incomplete or misidentified native audit")
			}
		})
	}
}
