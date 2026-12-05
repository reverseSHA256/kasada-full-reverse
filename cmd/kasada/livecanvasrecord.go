package main

// Canvas draw-call recorder.
//
// Every one of the five digest inputs the program hashes turned out to be the
// SAME declared ramp, domImageByte(i) = (i*7+13)&255: 177,538 bytes of canvas
// fingerprint with 11 distinct byte values and not one real pixel. The payload
// is therefore the right length and almost pure filler, which is exactly what
// the 52:1 compression ratio says (a real browser's is about 3:1).
//
// Fixing that the way the font, audio and OPFS gaps were fixed means measuring
// it: replay the program's own draw sequence in a real browser and capture what
// it actually renders. That needs the sequence WITH ARGUMENTS, which the fixture
// was discarding — the draw methods recorded no arguments at all and the
// drawing state (font, fillStyle, ...) was a plain property, so assignments to
// it were invisible.
//
// This records the ops in order with their arguments and emits a replay script.
// It observes; it invents nothing.
import (
	"fmt"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveCanvasOp is one recorded call or state assignment.
type liveCanvasOp struct {
	Op   string   `json:"op"`
	Args []string `json:"args"`
}

var liveCanvasOps []liveCanvasOp

// liveCanvasRecord appends an op, rendering each argument as a JS literal so
// the sequence can be replayed verbatim.
func liveCanvasRecord(op string, args []vm.LiveValue) {
	rendered := make([]string, 0, len(args))
	for _, a := range args {
		rendered = append(rendered, liveCanvasLiteral(a))
	}
	liveCanvasOps = append(liveCanvasOps, liveCanvasOp{Op: op, Args: rendered})
}

// liveCanvasLiteral renders one argument. A non-primitive is recorded as its
// type rather than guessed at, so a replay that would need it fails visibly.
func liveCanvasLiteral(v vm.LiveValue) string {
	if v.Object != nil {
		return "/*" + liveTypeOf(v) + "*/null"
	}
	switch v.Primitive.Kind {
	case vm.KindString:
		return strconv.Quote(v.Primitive.Str)
	case vm.KindNumber:
		return strconv.FormatFloat(v.Primitive.Num, 'g', -1, 64)
	case vm.KindBoolean:
		if v.Primitive.Num != 0 {
			return "true"
		}
		return "false"
	}
	return "undefined"
}

// liveCanvasReplayJS emits a script that reproduces the recorded sequence on a
// real canvas and returns each getImageData result. Run it in a browser to
// capture the pixels the program's own drawing actually produces.
func liveCanvasReplayJS() string {
	var b strings.Builder
	b.WriteString("(() => {\n  const reads = [];\n" +
		"  const cv = document.createElement('canvas');\n" +
		"  cv.width = 2000; cv.height = 300;\n" +
		"  const c = cv.getContext('2d', {willReadFrequently: true});\n")
	for _, op := range liveCanvasOps {
		args := strings.Join(op.Args, ",")
		switch {
		case strings.HasPrefix(op.Op, "set:"):
			if len(op.Args) == 1 {
				fmt.Fprintf(&b, "  c.%s = %s;\n", strings.TrimPrefix(op.Op, "set:"), op.Args[0])
			}
		case op.Op == "getImageData":
			fmt.Fprintf(&b, "  reads.push(Array.from(c.getImageData(%s).data));\n", args)
		default:
			fmt.Fprintf(&b, "  c.%s(%s);\n", op.Op, args)
		}
	}
	b.WriteString("  return reads.map(r => ({len: r.length, " +
		"distinct: new Set(r).size, b64: btoa(String.fromCharCode(...r))}));\n})()")
	return b.String()
}

// liveCanvasOpSummary is what the run reports: how many ops, how many pixel
// reads, and the op histogram, so the replay's completeness is checkable.
func liveCanvasOpSummary() map[string]any {
	counts := map[string]int{}
	reads := 0
	for _, op := range liveCanvasOps {
		counts[op.Op]++
		if op.Op == "getImageData" {
			reads++
		}
	}
	return map[string]any{"ops": len(liveCanvasOps), "pixel_reads": reads,
		"histogram": counts,
		"limitation": "Recorded from the Go run. Arguments that were objects are " +
			"rendered as a type comment, so a replay needing one fails visibly."}
}
