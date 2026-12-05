package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"testing"
)

func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// A real /tl answers 200 with ZERO bytes (Content-Length: 0), measured in six
// real-Chrome CDP captures and the native HAR. Advertising Chrome's encoding
// list means this client decodes bodies itself, so an empty body must read as
// empty rather than as a truncated-stream error: a decode error here aborts
// the chain before /mfc, the re-check and the protected request.
func TestLiveDecodeResponseBodyEmptyAndEncoded(t *testing.T) {
	for _, c := range []struct {
		name     string
		encoding string
		body     []byte
		want     string
		wantErr  bool
	}{
		{name: "empty plain", want: ""},
		{name: "empty declared gzip", encoding: "gzip", want: ""},
		{name: "empty declared br", encoding: "br", want: ""},
		{name: "empty declared zstd", encoding: "zstd", want: ""},
		{name: "gzip body", encoding: "gzip", body: gzipped(t, "reload"), want: "reload"},
		{name: "plain body", body: []byte("reload"), want: "reload"},
		{name: "unknown encoding", encoding: "snappy", body: []byte("x"), wantErr: true},
		{name: "truncated gzip", encoding: "gzip", body: []byte{0x1f, 0x8b, 0x08}, wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			response := &http.Response{Header: http.Header{},
				Body: io.NopCloser(bytes.NewReader(c.body))}
			if c.encoding != "" {
				response.Header.Set("Content-Encoding", c.encoding)
			}
			read, err := liveDecodeResponseBody(response, 1<<20)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %q", read)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(read) != c.want {
				t.Fatalf("got %q, want %q", read, c.want)
			}
		})
	}
}
