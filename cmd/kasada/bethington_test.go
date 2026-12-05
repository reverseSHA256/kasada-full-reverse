package main

import "testing"

func TestBethingtonRejectsEndpointErrorsInsideSuccessfulProtocol(t *testing.T) {
	for _, raw := range []string{
		`{"isError":false,"content":[{"type":"text","text":"{\"error\":\"Program not found\"}"}]}`,
		`{"content":[{"type":"text","text":"{\"success\":false}"}]}`,
		`{"isError":true,"content":[{"type":"text","text":"failed"}]}`,
		`{"content":[]}`,
	} {
		if validateBethingtonResult([]byte(raw)) == nil {
			t.Fatalf("accepted failed result: %s", raw)
		}
	}
	for _, raw := range []string{
		`{"content":[{"type":"text","text":"decompiled C"}]}`,
		`{"content":[{"type":"text","text":"{\"truncated\":true,\"chain\":[]}"}]}`,
	} {
		if err := validateBethingtonResult([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
}
