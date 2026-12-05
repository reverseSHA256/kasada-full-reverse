package main

// Accessor for the measured canvas pixels in livecanvaspixelsdata.go.
import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	liveCanvasOnce  sync.Once
	liveCanvasCache map[string][]byte
)

// liveCanvasPixels returns the pixels a real browser rendered for a read of
// this size, and whether that size was ever measured. An unmeasured size is
// refused rather than filled in, so a missing measurement shows up as a
// visibly unanswered read instead of a fabricated fingerprint.
func liveCanvasPixels(width, height int) ([]byte, bool) {
	liveCanvasOnce.Do(func() {
		liveCanvasCache = map[string][]byte{}
		for key, encoded := range liveCanvasMeasured {
			packed, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				continue
			}
			reader, err := gzip.NewReader(bytes.NewReader(packed))
			if err != nil {
				continue
			}
			raw, err := io.ReadAll(reader)
			_ = reader.Close()
			if err == nil {
				liveCanvasCache[key] = raw
			}
		}
	})
	if width <= 0 || height <= 0 {
		return nil, false
	}
	if os.Getenv("LIVE904_NO_CANVAS") != "" {
		// EXPERIMENT ONLY (LIVE904_NO_CANVAS=1): refuse every size, to measure
		// what the canvas collector actually contributes to the body.
		return nil, false
	}
	raw, ok := liveCanvasCache[strconv.Itoa(width)+"x"+strconv.Itoa(height)]
	if !ok || len(raw) != width*height*4 {
		return nil, false
	}
	return raw, true
}

// liveCanvasUnmeasured records every getImageData size the measurement does not
// cover, so a read falling back to the declared ramp is visible in the report
// rather than silently passing for a rendering.
var liveCanvasUnmeasured []string

// liveCanvasMeasuredJS renders the measured pixels for the oracle fixture as a
// map of latin1 strings, so both hosts read identical bytes from one table.
func liveCanvasMeasuredJS() string {
	keys := make([]string, 0, len(liveCanvasMeasured))
	for key := range liveCanvasMeasured {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		fields := strings.SplitN(key, "x", 2)
		if len(fields) != 2 {
			continue
		}
		w, _ := strconv.Atoi(fields[0])
		h, _ := strconv.Atoi(fields[1])
		raw, ok := liveCanvasPixels(w, h)
		if !ok {
			continue
		}
		units := make([]rune, len(raw))
		for i, b := range raw {
			units[i] = rune(b)
		}
		parts = append(parts, strconv.Quote(key)+":"+strconv.QuoteToASCII(string(units)))
	}
	return "{" + strings.Join(parts, ",") + "}"
}
