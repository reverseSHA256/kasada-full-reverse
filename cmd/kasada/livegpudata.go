package main

// WebGPU, measured in real Chrome 155.
//
// `navigator.gpu.requestAdapter` resolved NULL in this realm (livenavfixture.go
// had `Kind: "resolve", Value: nil`). The live program races
// requestAdapter() against a setTimeout and ALSO asks with
// forceFallbackAdapter, and the null answer is what left `context.sent` null at
// step 359,299, so `yyx.call(t0, null)` then read `.length` of null
// (remaining.md §2.31g).
//
// MEASURED in real Google Chrome 155.0.8059.85 on https://www.twitch.tv/ with
// navigator.webdriver false, via -mode live-chrome-measure:
// requestAdapter() resolves a GPUAdapter, and requestAdapter({
// forceFallbackAdapter: true }) resolves NULL -- so only the fallback ask is
// legitimately null. `isFallbackAdapter` is `undefined` on the adapter: it was
// removed from the spec and Chrome no longer exposes it.

// liveGPUPrototypeNames is Object.getOwnPropertyNames(GPU.prototype).
var liveGPUPrototypeNames = []string{"wgslLanguageFeatures", "getPreferredCanvasFormat", "requestAdapter", "constructor"}

// liveGPUAdapterPrototypeNames is Object.getOwnPropertyNames(GPUAdapter.prototype).
var liveGPUAdapterPrototypeNames = []string{"features", "limits", "info", "requestDevice", "constructor"}

// liveGPUPreferredCanvasFormat is navigator.gpu.getPreferredCanvasFormat().
const liveGPUPreferredCanvasFormat = "bgra8unorm"

// liveGPUWGSLLanguageFeatures is Array.from(navigator.gpu.wgslLanguageFeatures).
var liveGPUWGSLLanguageFeatures = []string{"packed_4x8_integer_dot_product", "subgroup_uniformity", "immediate_address_space", "linear_indexing", "subgroup_id", "readonly_and_readwrite_storage_textures", "swizzle_assignment", "unrestricted_pointer_parameters", "buffer_view", "texture_formats_tier1", "texture_and_sampler_let", "pointer_composite_access", "uniform_buffer_standard_layout"}

// liveGPUAdapterFeatures is Array.from(adapter.features), sorted, 23 entries.
var liveGPUAdapterFeatures = []string{
	"bgra8unorm-storage",
	"clip-distances",
	"core-features-and-limits",
	"depth-clip-control",
	"depth32float-stencil8",
	"dual-source-blending",
	"float32-blendable",
	"float32-filterable",
	"indirect-first-instance",
	"primitive-index",
	"rg11b10ufloat-renderable",
	"shader-f16",
	"subgroup-size-control",
	"subgroups",
	"texture-component-swizzle",
	"texture-compression-astc",
	"texture-compression-astc-sliced-3d",
	"texture-compression-bc",
	"texture-compression-bc-sliced-3d",
	"texture-compression-etc2",
	"texture-formats-tier1",
	"texture-formats-tier2",
	"timestamp-query",
}

// liveGPUAdapterInfo is adapter.info.
var liveGPUAdapterInfo = map[string]string{
	"vendor":       "apple",
	"architecture": "metal-3",
	"device":       "",
	"description":  "",
}

// liveGPUAdapterLimitOrder is the order GPUSupportedLimits.prototype declares.
var liveGPUAdapterLimitOrder = []string{
	"maxTextureDimension1D",
	"maxTextureDimension2D",
	"maxTextureDimension3D",
	"maxTextureArrayLayers",
	"maxBindGroups",
	"maxBindGroupsPlusVertexBuffers",
	"maxBindingsPerBindGroup",
	"maxDynamicUniformBuffersPerPipelineLayout",
	"maxDynamicStorageBuffersPerPipelineLayout",
	"maxSampledTexturesPerShaderStage",
	"maxSamplersPerShaderStage",
	"maxStorageBuffersPerShaderStage",
	"maxStorageTexturesPerShaderStage",
	"maxUniformBuffersPerShaderStage",
	"maxUniformBufferBindingSize",
	"maxStorageBufferBindingSize",
	"minUniformBufferOffsetAlignment",
	"minStorageBufferOffsetAlignment",
	"maxVertexBuffers",
	"maxBufferSize",
	"maxVertexAttributes",
	"maxVertexBufferArrayStride",
	"maxInterStageShaderVariables",
	"maxColorAttachments",
	"maxColorAttachmentBytesPerSample",
	"maxComputeWorkgroupStorageSize",
	"maxComputeInvocationsPerWorkgroup",
	"maxComputeWorkgroupSizeX",
	"maxComputeWorkgroupSizeY",
	"maxComputeWorkgroupSizeZ",
	"maxComputeWorkgroupsPerDimension",
	"maxImmediateSize",
	"maxStorageBuffersInFragmentStage",
	"maxStorageTexturesInFragmentStage",
	"maxStorageBuffersInVertexStage",
	"maxStorageTexturesInVertexStage",
}

// liveGPUAdapterLimits is adapter.limits, 36 entries.
var liveGPUAdapterLimits = map[string]float64{
	"maxTextureDimension1D":                     16384,
	"maxTextureDimension2D":                     16384,
	"maxTextureDimension3D":                     2048,
	"maxTextureArrayLayers":                     2048,
	"maxBindGroups":                             4,
	"maxBindGroupsPlusVertexBuffers":            24,
	"maxBindingsPerBindGroup":                   1000,
	"maxDynamicUniformBuffersPerPipelineLayout": 10,
	"maxDynamicStorageBuffersPerPipelineLayout": 8,
	"maxSampledTexturesPerShaderStage":          48,
	"maxSamplersPerShaderStage":                 16,
	"maxStorageBuffersPerShaderStage":           10,
	"maxStorageTexturesPerShaderStage":          8,
	"maxUniformBuffersPerShaderStage":           12,
	"maxUniformBufferBindingSize":               65536,
	"maxStorageBufferBindingSize":               4294967292,
	"minUniformBufferOffsetAlignment":           256,
	"minStorageBufferOffsetAlignment":           256,
	"maxVertexBuffers":                          8,
	"maxBufferSize":                             4294967292,
	"maxVertexAttributes":                       30,
	"maxVertexBufferArrayStride":                2048,
	"maxInterStageShaderVariables":              28,
	"maxColorAttachments":                       8,
	"maxColorAttachmentBytesPerSample":          128,
	"maxComputeWorkgroupStorageSize":            32768,
	"maxComputeInvocationsPerWorkgroup":         1024,
	"maxComputeWorkgroupSizeX":                  1024,
	"maxComputeWorkgroupSizeY":                  1024,
	"maxComputeWorkgroupSizeZ":                  64,
	"maxComputeWorkgroupsPerDimension":          65535,
	"maxImmediateSize":                          64,
	"maxStorageBuffersInFragmentStage":          10,
	"maxStorageTexturesInFragmentStage":         8,
	"maxStorageBuffersInVertexStage":            10,
	"maxStorageTexturesInVertexStage":           8,
}
