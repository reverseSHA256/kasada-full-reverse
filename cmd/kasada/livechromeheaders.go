package main

// Chrome's request-header surface, and the decoders that make it honest.
//
// The user asked whether anything in our request leaks. It did. Captured off
// the wire (our own HTTP/2 HEADERS frame, read back from a fingerprinting
// probe) and compared with the real `POST /tl` REA captured from Chrome 155:
//
//	leak                  ours                       real Chrome 155
//	accept-encoding       "gzip"                     "gzip, deflate, br, zstd"
//	pseudo-header order   a,m,p,s (Go sorts)         m,a,s,p
//	missing entirely      -                          Origin, Referer,
//	                                                 Sec-Fetch-Site/Mode/Dest,
//	                                                 priority
//
// `accept-encoding: gzip` on its own is Go's default and a textbook Go-client
// signature: no browser sends that alone.
//
// Advertising an encoding we cannot decode would be worse than the leak, so
// the full Chrome list comes WITH decoders. Setting Accept-Encoding by hand
// also switches off net/http's automatic gzip handling, which is why the
// response side has to be unwrapped here rather than left to the transport —
// miss that and every gzipped body (the /fp document is gzipped) arrives as
// compressed bytes and parses as garbage.
import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// liveChromeAcceptEncoding is what real Chrome 155 advertises, measured on the
// real /tl request.
const liveChromeAcceptEncoding = "gzip, deflate, br, zstd"

// liveApplyChromeRequestHeaders sets the headers a browser sends that our
// client was not sending, in addition to the UA, language and client hints.
//
// `origin` and `referer` are caller-supplied because they are per-request
// facts, not constants: on the real /tl they were the fp_host origin and the
// /fp page URL. A caller that passes empty strings gets them omitted rather
// than set to something invented.
func liveApplyChromeRequestHeaders(request *http.Request, origin, referer, fetchSite string) {
	request.Header.Set("User-Agent", liveChromeUA)
	request.Header.Set("Accept-Language", liveChromeAcceptLanguage)
	request.Header.Set("Accept-Encoding", liveChromeAcceptEncoding)
	for name, value := range liveChromeClientHints() {
		request.Header.Set(name, value)
	}
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	if referer != "" {
		request.Header.Set("Referer", referer)
	}
	if fetchSite != "" {
		request.Header.Set("Sec-Fetch-Site", fetchSite)
	}
}

// liveDecodeResponseBody reads a response body, undoing whatever
// Content-Encoding the server applied.
//
// Needed because setting Accept-Encoding explicitly disables net/http's
// transparent gzip. An unknown encoding is an ERROR rather than a silent
// passthrough: returning compressed bytes as if they were plain is how a
// parser ends up blaming the data for a transport bug.
func liveDecodeResponseBody(response *http.Response, limit int64) ([]byte, error) {
	encoding := strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding")))
	reader := io.LimitReader(response.Body, limit)
	// A zero-byte body is zero bytes whatever the Content-Encoding header says.
	//
	// Measured need: the real `POST /tl` answers 200 with Content-Length 0 (six
	// real-Chrome CDP captures and the native HAR). gzip and brotli both report
	// EOF / unexpected EOF on an empty stream, so decoding an empty body as if
	// it were a stream turns the normal /tl answer into a read error and aborts
	// the chain before /mfc, the re-check and the protected request.
	if encoding != "" && encoding != "identity" {
		head, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		if len(head) == 0 {
			return head, nil
		}
		reader = bytes.NewReader(head)
	}
	switch encoding {
	case "", "identity":
		return io.ReadAll(reader)
	case "gzip":
		unpacked, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("gzip response: %w", err)
		}
		defer unpacked.Close()
		return io.ReadAll(unpacked)
	case "deflate":
		unpacked := flate.NewReader(reader)
		defer unpacked.Close()
		return io.ReadAll(unpacked)
	case "br":
		return io.ReadAll(brotli.NewReader(reader))
	case "zstd":
		unpacked, err := zstd.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("zstd response: %w", err)
		}
		defer unpacked.Close()
		return io.ReadAll(unpacked)
	}
	return nil, fmt.Errorf("the server answered with Content-Encoding %q, which this "+
		"client advertised but cannot decode", encoding)
}
