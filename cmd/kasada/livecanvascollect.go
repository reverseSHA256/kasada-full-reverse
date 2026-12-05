package main

// Canvas pixel collector.
//
// The measured pixels are tens of kilobytes; copying them out of a browser
// console by hand corrupts them (it did, on the second read). So Go serves the
// replay page itself and receives the result over loopback: same origin, no
// CORS, no transcription, and the bytes are verified on arrival.
import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/format"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// liveCanvasCollect serves the replay script at / and stores what it posts.
func liveCanvasCollect(replayPath, out string) error {
	replay, err := os.ReadFile(replayPath)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	done := make(chan []byte, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The page replays the recorded sequence and posts the raw bytes of
		// every getImageData back, gzipped, so nothing is retyped.
		fmt.Fprintf(w, `<!doctype html><meta charset=utf-8><title>collecting</title>
<body><pre id=o>running</pre><script>
(async () => {
  let reads;
  try { reads = %s; } catch (e) {
    document.getElementById('o').textContent = 'ERROR ' + e; return; }
  const packed = [];
  for (const r of reads) {
    const raw = Uint8Array.from(atob(r.b64), c => c.charCodeAt(0));
    const cs = new CompressionStream('gzip');
    const wr = cs.writable.getWriter(); wr.write(raw); wr.close();
    const gz = new Uint8Array(await new Response(cs.readable).arrayBuffer());
    let s = ''; for (let i = 0; i < gz.length; i += 4096)
      s += String.fromCharCode(...gz.subarray(i, i + 4096));
    packed.push({bytes: raw.length, distinct: new Set(raw).size, gz: btoa(s)});
  }
  await fetch('/collect', {method: 'POST', body: JSON.stringify(packed)});
  document.getElementById('o').textContent = 'posted ' + packed.length + ' reads';
  document.title = 'done';
})();
</script></body>`, replay)
	})
	mux.HandleFunc("/collect", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 32<<20))
		w.WriteHeader(http.StatusNoContent)
		select {
		case done <- body:
		default:
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()
	fmt.Printf("replay page: http://%s/\n", listener.Addr().String())

	var body []byte
	select {
	case body = <-done:
	case <-time.After(3 * time.Minute):
		_ = server.Close()
		return fmt.Errorf("no canvas result posted within 3 minutes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)

	var reads []struct {
		Bytes    int    `json:"bytes"`
		Distinct int    `json:"distinct"`
		GZ       string `json:"gz"`
	}
	if err = json.Unmarshal(body, &reads); err != nil {
		return err
	}
	// Verify every read decompresses to the length the page reported before
	// anything is written, so a corrupted transfer cannot become a fixture.
	summary := []map[string]any{}
	for i, read := range reads {
		packed, err := decodeBase64(read.GZ)
		if err != nil {
			return fmt.Errorf("read %d base64: %w", i, err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			return fmt.Errorf("read %d gzip: %w", i, err)
		}
		raw, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			return fmt.Errorf("read %d inflate: %w", i, err)
		}
		if len(raw) != read.Bytes {
			return fmt.Errorf("read %d inflated to %d bytes, page said %d",
				i, len(raw), read.Bytes)
		}
		distinct := map[byte]bool{}
		for _, b := range raw {
			distinct[b] = true
		}
		if err = os.WriteFile(filepath.Join(out, fmt.Sprintf("canvas-%d.bin", i)), raw, 0600); err != nil {
			return err
		}
		summary = append(summary, map[string]any{"read": i, "bytes": len(raw),
			"pixels": len(raw) / 4, "distinct_bytes": len(distinct), "gzip_b64_len": len(read.GZ)})
		fmt.Printf("read %d: %d bytes (%d px) distinct=%d\n", i, len(raw), len(raw)/4, len(distinct))
	}
	// Emit the Go table directly, the way livechromedata.go is generated, so
	// the measured bytes never pass through a hand copy.
	if err = liveCanvasEmitTable(reads, replay); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "canvas-reads.json"), map[string]any{
		"reads": summary, "source": replayPath,
		"note": "Raw pixel bytes the program's own draw sequence renders in a real " +
			"browser, collected over loopback so nothing was retyped.",
	})
}

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// liveCanvasEmitTable writes cmd/kasada/livecanvaspixelsdata.go.
// Reads are keyed by their getImageData dimensions, parsed out of the replay
// script so the key cannot drift from the call it describes.
func liveCanvasEmitTable(reads []struct {
	Bytes    int    `json:"bytes"`
	Distinct int    `json:"distinct"`
	GZ       string `json:"gz"`
}, replay []byte) error {
	dims := regexp.MustCompile(`getImageData\(\s*[-\d.]+\s*,\s*[-\d.]+\s*,\s*([\d]+)\s*,\s*([\d]+)\s*\)`).
		FindAllStringSubmatch(string(replay), -1)
	if len(dims) != len(reads) {
		return fmt.Errorf("replay has %d getImageData calls but %d reads were posted",
			len(dims), len(reads))
	}
	var code strings.Builder
	code.WriteString(`package main

// Code generated by -mode live-canvas-collect; DO NOT EDIT.
//
// Pixels the program's OWN 300-op draw sequence renders in a real browser.
//
// Every one of the five digest inputs the program hashed used to be the same
// declared ramp, domImageByte(i) = (i*7+13)&255 - 177,538 bytes of canvas
// fingerprint with 11 distinct byte values and not one real pixel. A 52:1 gzip
// ratio gave it away, against about 23:1 for a real browser.
//
// So the draw sequence was recorded WITH ARGUMENTS and replayed in Chrome 152,
// the same headless Chrome whose /tl the live host accepted. Go served the
// replay page and received the bytes over loopback, verifying each read's
// inflated length on arrival, because a hand copy had already corrupted one.
//
// Keyed by getImageData dimensions, which are distinct for all five reads, so
// the key cannot drift from the call it describes. A size that was never
// measured is deliberately NOT answered: an invented rendering would be a
// fabricated fingerprint, and an unanswered read surfaces instead.

// liveCanvasMeasured maps "<w>x<h>" to gzipped, base64 pixel bytes.
var liveCanvasMeasured = map[string]string{
`)
	for i, read := range reads {
		fmt.Fprintf(&code, "\t// read %d: %d bytes, %d distinct byte values\n\t%q: %q,\n",
			i, read.Bytes, read.Distinct, dims[i][1]+"x"+dims[i][2], read.GZ)
	}
	code.WriteString("}\n")
	formatted, err := format.Source([]byte(code.String()))
	if err != nil {
		return err
	}
	fmt.Printf("wrote livecanvaspixelsdata.go with %d measured reads\n", len(reads))
	return os.WriteFile("cmd/kasada/livecanvaspixelsdata.go", formatted, 0600)
}
