package main

// The WebGL constant NAMES for every parameter livegldata.go measured.
//
// Why this file exists. `livedomfixture.go` exposed exactly five constants on
// the WebGL context — VENDOR, RENDERER, VERSION, MAX_TEXTURE_SIZE and
// SHADING_LANGUAGE_VERSION — while `liveGLRealStrings`/`liveGLRealNumbers`/
// `liveGLRealArrays` hold measured answers for **29** parameters. The program
// reads a constant by NAME and passes the number it gets to getParameter:
//
//	gl.getParameter(gl.ALIASED_LINE_WIDTH_RANGE).join(",")
//
// With the name absent that is `getParameter(undefined)`, which misses the
// keyed lookup and returns null, and `.join()` on null throws — four such
// throws in one run, traced through the throws report's own path
// (`c xmq getParameter ALIASED_LINE_WIDTH_RANGE join`). So 24 measured values
// were unreachable for want of their names.
//
// PROVENANCE, stated precisely because it is not the usual one. The numbers
// came from a real-Chrome measurement; these NAMES are from the WebGL and
// OpenGL ES specifications, which fix them identically in every
// implementation — the same category of input as "display-mode: browser is the
// CSS definition of a non-installed context" in livematchmedia.go, not a
// measurement of this device.
//
// That distinction matters for the failure mode. A missing name yields a
// missing value; a WRONG name yields a plausible value under the wrong
// parameter, which is worse. So two safeguards: installLiveGLConstants fails
// loudly if any measured key has no name here, and
// evidence/2026-10-21/measure/glconstants.js asks a real browser for every
// pairing so the whole table can be confirmed rather than trusted.

import (
	"fmt"
	"sort"
)

// liveGLConstantNames maps each measured parameter's number to its spec name.
var liveGLConstantNames = map[int]string{
	// Strings.
	7936:  "VENDOR",
	7937:  "RENDERER",
	7938:  "VERSION",
	35724: "SHADING_LANGUAGE_VERSION",
	// Arrays.
	3386:  "MAX_VIEWPORT_DIMS",
	33901: "ALIASED_POINT_SIZE_RANGE",
	33902: "ALIASED_LINE_WIDTH_RANGE",
	// Scalars.
	3379:  "MAX_TEXTURE_SIZE",
	3408:  "SUBPIXEL_BITS",
	3410:  "RED_BITS",
	3411:  "GREEN_BITS",
	3412:  "BLUE_BITS",
	3413:  "ALPHA_BITS",
	3414:  "DEPTH_BITS",
	3415:  "STENCIL_BITS",
	32883: "MAX_3D_TEXTURE_SIZE",
	34024: "MAX_RENDERBUFFER_SIZE",
	34076: "MAX_CUBE_MAP_TEXTURE_SIZE",
	34852: "MAX_DRAW_BUFFERS",
	34921: "MAX_VERTEX_ATTRIBS",
	34930: "MAX_TEXTURE_IMAGE_UNITS",
	35071: "MAX_ARRAY_TEXTURE_LAYERS",
	35660: "MAX_VERTEX_TEXTURE_IMAGE_UNITS",
	35661: "MAX_COMBINED_TEXTURE_IMAGE_UNITS",
	36063: "MAX_COLOR_ATTACHMENTS",
	36183: "MAX_SAMPLES",
	36347: "MAX_VERTEX_UNIFORM_VECTORS",
	36348: "MAX_VARYING_VECTORS",
	36349: "MAX_FRAGMENT_UNIFORM_VECTORS",
	35374: "MAX_COMBINED_UNIFORM_BLOCKS",
	35375: "MAX_UNIFORM_BUFFER_BINDINGS",
	35377: "MAX_COMBINED_VERTEX_UNIFORM_COMPONENTS",
	35379: "MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS",
}

// liveGLMeasuredKeys lists every parameter number the measured tables answer.
func liveGLMeasuredKeys() []int {
	keys := []int{}
	for k := range liveGLRealStrings {
		keys = append(keys, k)
	}
	for k := range liveGLRealNumbers {
		keys = append(keys, k)
	}
	for k := range liveGLRealArrays {
		keys = append(keys, k)
	}
	return keys
}

// liveGLConstantCoverage fails if any measured parameter has no name, so a
// value can never again be measured and then left unreachable.
func liveGLConstantCoverage() error {
	missing := []int{}
	for _, key := range liveGLMeasuredKeys() {
		if _, ok := liveGLConstantNames[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("measured WebGL parameters with no constant name: %v", missing)
	}
	return nil
}

// liveGLSortedConstantKeys gives the names in a stable order so the Go host and
// the JS twin emit the same object and the step comparison stays meaningful.
func liveGLSortedConstantKeys() []int {
	keys := make([]int, 0, len(liveGLConstantNames))
	for k := range liveGLConstantNames {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}
