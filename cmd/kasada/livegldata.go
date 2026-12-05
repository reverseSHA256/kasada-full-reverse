package main

// MEASURED WebGL2 state of THIS machine, captured in REAL Google Chrome 155 at
// the live /fp origin via -mode live-chrome-measure. Generated; do not
// hand-edit.
//
// The fixture previously answered 10 numeric parameters and claimed an "Apple
// M1" renderer. Both were wrong for this machine: it is an Apple M5 Pro with
// 15 logical cores, and roughly fifteen parameters the program can query had
// no answer at all. MAX_VIEWPORT_DIMS was also a SCALAR where WebGL returns a
// two-element array, which is a type error rather than a wrong value.

// liveGLRealStrings are the string-valued parameters.
var liveGLRealStrings = map[int]string{
	7936:  "WebKit",
	7937:  "WebKit WebGL",
	7938:  "WebGL 2.0 (OpenGL ES 3.0 Chromium)",
	35724: "WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)",
}

// liveGLRealNumbers are the scalar numeric parameters.
var liveGLRealNumbers = map[int]float64{
	// 2026-10-25: read from the decrypted real Chrome body (rows 25, 117,
	// 177, 357): MAX_COMBINED_UNIFORM_BLOCKS, MAX_UNIFORM_BUFFER_BINDINGS,
	// MAX_COMBINED_VERTEX/FRAGMENT_UNIFORM_COMPONENTS.
	35374: 32,
	35375: 32,
	35377: 69632,
	35379: 69632,
	3379:  16384,
	3408:  4,
	3410:  8,
	3411:  8,
	3412:  8,
	3413:  8,
	3414:  24,
	3415:  0,
	32883: 2048,
	34024: 16384,
	34076: 16384,
	34852: 8,
	34921: 16,
	34930: 16,
	35071: 2048,
	35660: 16,
	35661: 32,
	36063: 8,
	36183: 8,
	36347: 1024,
	36348: 30,
	36349: 1024,
}

// liveGLRealArrays are the parameters WebGL returns as typed arrays.
var liveGLRealArrays = map[int][]float64{
	3386:  {16384, 16384},
	33901: {1, 511},
	33902: {1, 1},
}

// liveGLUnmaskedVendor and liveGLUnmaskedRenderer are the
// WEBGL_debug_renderer_info answers.
const (
	liveGLUnmaskedVendor   = "Google Inc. (Apple)"
	liveGLUnmaskedRenderer = "ANGLE (Apple, ANGLE Metal Renderer: Apple M5 Pro, Unspecified Version)"
)

// liveGLExtensions is getSupportedExtensions(): 36 entries in Chrome's order.
var liveGLExtensions = []string{
	"EXT_clip_control", "EXT_color_buffer_float", "EXT_color_buffer_half_float",
	"EXT_conservative_depth", "EXT_depth_clamp", "EXT_disjoint_timer_query_webgl2",
	"EXT_float_blend", "EXT_polygon_offset_clamp", "EXT_render_snorm",
	"EXT_texture_compression_bptc", "EXT_texture_compression_rgtc", "EXT_texture_filter_anisotropic",
	"EXT_texture_mirror_clamp_to_edge", "EXT_texture_norm16", "KHR_parallel_shader_compile",
	"NV_shader_noperspective_interpolation", "OES_draw_buffers_indexed", "OES_sample_variables",
	"OES_shader_multisample_interpolation", "OES_texture_float_linear", "WEBGL_blend_func_extended",
	"WEBGL_clip_cull_distance", "WEBGL_compressed_texture_astc", "WEBGL_compressed_texture_etc",
	"WEBGL_compressed_texture_etc1", "WEBGL_compressed_texture_pvrtc", "WEBGL_compressed_texture_s3tc",
	"WEBGL_compressed_texture_s3tc_srgb", "WEBGL_debug_renderer_info", "WEBGL_debug_shaders",
	"WEBGL_lose_context", "WEBGL_multi_draw", "WEBGL_polygon_mode",
	"WEBGL_provoking_vertex", "WEBGL_render_shared_exponent", "WEBGL_stencil_texturing",
}

// liveGLContextAttributes is getContextAttributes().
var liveGLContextAttributes = []struct {
	Name string
	Bool bool
	Str  string
}{
	{Name: "alpha", Bool: true},
	{Name: "antialias", Bool: true},
	{Name: "depth", Bool: true},
	{Name: "desynchronized", Bool: false},
	{Name: "failIfMajorPerformanceCaveat", Bool: false},
	{Name: "powerPreference", Str: "default"},
	{Name: "premultipliedAlpha", Bool: true},
	{Name: "preserveDrawingBuffer", Bool: false},
	{Name: "stencil", Bool: false},
	{Name: "xrCompatible", Bool: false},
}
