// vmresearch orchestrates reference tools. It is deliberately separate from
// the pure-Go production analysis pipeline in vmtool.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type toolRun struct {
	Command      []string `json:"command"`
	Started      string   `json:"started_utc"`
	ElapsedMS    int64    `json:"elapsed_ms"`
	Error        string   `json:"error,omitempty"`
	InputSHA256  string   `json:"input_sha256,omitempty"`
	OutputSHA256 string   `json:"output_sha256,omitempty"`
	Disposition  string   `json:"disposition,omitempty"`
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}
func execute(ctx context.Context, log string, command ...string) toolRun {
	start := time.Now()
	r := toolRun{Command: command, Started: start.UTC().Format(time.RFC3339Nano)}
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		r.Error = err.Error()
	}
	if err := os.WriteFile(log, b, 0600); err != nil {
		r.Error += "; log: " + err.Error()
	}
	r.ElapsedMS = time.Since(start).Milliseconds()
	return r
}

func preprocess(input, out string) error {
	data, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	bin := filepath.Join(home, ".local/re-tools/node_modules/.bin")
	// Each tool gets its own clock: REstringer on a generated harness with an
	// async tail took 282 s, which exhausted a shared 5-minute budget.
	wctx, wcancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer wcancel()
	wdir := filepath.Join(out, "webcrack-2.16.0")
	w := execute(wctx, filepath.Join(out, "webcrack.log"), filepath.Join(bin, "webcrack"), input, "-o", wdir)
	w.InputSHA256 = digest(data)
	runs := []toolRun{w}
	defer func() { _ = writeJSON(filepath.Join(out, "tool-runs.json"), runs) }()
	if w.Error != "" {
		return fmt.Errorf("webcrack: %s", w.Error)
	}
	intermediate := filepath.Join(wdir, "deobfuscated.js")
	b, err := os.ReadFile(intermediate)
	if err != nil {
		return err
	}
	runs[0].OutputSHA256 = digest(b)
	rpath := filepath.Join(out, "restringer-2.3.0.js")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	r := execute(ctx, filepath.Join(out, "restringer.log"), filepath.Join(bin, "restringer"), intermediate, "-o", rpath, "-m", "600")
	r.InputSHA256 = digest(b)
	if rb, err := os.ReadFile(rpath); err == nil {
		r.OutputSHA256 = digest(rb)
	} else if os.IsNotExist(err) && r.Error == "" {
		log, logErr := os.ReadFile(filepath.Join(out, "restringer.log"))
		if logErr == nil && strings.Contains(string(log), "Nothing was deobfuscated") {
			r.Disposition = "no transform; REstringer emitted no file; retain Webcrack artifact"
		} else {
			r.Error = "REstringer returned success without output or an explicit no-transform result"
		}
	} else if r.Error == "" {
		r.Error = err.Error()
	}
	// REstringer 2.3.0 can finish, print "Saved <path>", then die on an EPIPE
	// while tearing down its evaluation sandbox. The saved file is the complete
	// transform. Accept exactly that case, keep the error text, and say so.
	if r.Error != "" && r.OutputSHA256 != "" {
		log, logErr := os.ReadFile(filepath.Join(out, "restringer.log"))
		if logErr == nil && strings.Contains(string(log), "[+] Saved "+rpath) && strings.Contains(string(log), "EPIPE") {
			r.Disposition = "output saved before a post-save sandbox EPIPE; saved file retained as the complete transform; exit error kept"
			runs = append(runs, r)
			return nil
		}
	}
	runs = append(runs, r)
	if r.Error != "" {
		return fmt.Errorf("restringer: %s", r.Error)
	}
	return nil
}

// Only script response bytes are extracted. Request URLs, cookies and tokens
// are never copied from the HAR into the derived build manifest.
func harBuild(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var h struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				Response struct {
					Content struct{ Text, Encoding string } `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err = json.Unmarshal(b, &h); err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	manifest := map[string]any{"har_sha256": digest(b), "entries": len(h.Log.Entries), "ips_body_stored": false}
	count := 0
	for _, e := range h.Log.Entries {
		endpoint := filepath.Base(strings.SplitN(e.Request.URL, "?", 2)[0])
		if endpoint == "ips.js" && e.Response.Content.Text != "" {
			manifest["ips_body_stored"] = true
		}
		if endpoint != "p.js" || e.Response.Content.Text == "" {
			continue
		}
		data := []byte(e.Response.Content.Text)
		if e.Response.Content.Encoding == "base64" {
			data, err = base64.StdEncoding.DecodeString(e.Response.Content.Text)
			if err != nil {
				return err
			}
		} else if e.Response.Content.Encoding != "" {
			return fmt.Errorf("unsupported HAR content encoding")
		}
		count++
		name := fmt.Sprintf("p-%d.js", count)
		if err = os.WriteFile(filepath.Join(out, name), data, 0600); err != nil {
			return err
		}
		manifest[name] = map[string]any{"sha256": digest(data), "bytes": len(data)}
	}
	manifest["p_js_bodies"] = count
	return writeJSON(filepath.Join(out, "manifest.json"), manifest)
}

func main() {
	mode := flag.String("mode", "", "preprocess, har-build, browser, ast, public-capture, coverage, unwrap-live, extract-live, profile-live, trace-live, browser-live, verify-chunks, crypto-observations, live-primitives, native-call-probes, frame-trace, export-function, export-module, cipher-probes, cipher-probes-goja, verify-cipher, cipher-input-probes, verify-cipher-inputs, inspect-data-factory, or verify-data-factory")
	input := flag.String("input", "source/p.js", "reference source or HAR")
	compare := flag.String("compare", "", "second source for Babel structural comparison")
	scenario := flag.String("scenario", "boot", "browser: boot, configure, or primitives")
	reference := flag.String("reference", "", "original-code JSON oracle for live extraction")
	trace := flag.String("trace", "", "original live execution trace for dynamic-dispatch validation")
	html := flag.String("html", "", "captured challenge HTML for a controlled ips.js browser run")
	cdp := flag.Bool("cdp", false, "disabled: user prohibits CDP; retained only to reject historical commands explicitly")
	values := flag.Bool("values", false, "retain primitive values and opaque object identities in private live-browser evidence")
	nativeCalls := flag.Bool("native-calls", false, "derived handler experiment logging actual builtin-apply argument reads")
	cipherSource := flag.String("cipher-source", "", "exact original cipher function UTF-16 units for optional input-Get capture")
	factoryProbes := flag.Bool("factory-probes", false, "probe observed data-factory VM closures on synthetic numeric arrays")
	factoryTag := flag.Int("factory-tag", 2, "data-factory selector for synthetic probes (0, 1 or 2)")
	entry := flag.Int("entry", 0, "controlled ips.js encoder probe entry (synthetic inputs only)")
	frame := flag.Int("frame", 0, "runtime frame identity to inspect")
	frameEntry := flag.Int("frame-entry", 0, "select observed frame instances by their entry PC")
	function := flag.Int("function", 0, "opaque runtime function identity from the selected capture")
	at := flag.String("at", "", "RFC3339 timestamp for the live decoder's time buckets")
	key := flag.Uint("handler-key", 147, "live handler key established by original-code probing")
	out := flag.String("out", "evidence/2026-10-15/deep", "private evidence directory")
	flag.Parse()
	if *cdp {
		fmt.Fprintln(os.Stderr, "CDP is disabled by the user's standing instruction; use native Chrome, goja or Babel AST")
		os.Exit(1)
	}
	var err error
	switch *mode {
	case "preprocess":
		err = preprocess(*input, *out)
	case "live-cd-check":
		err = liveCDCheck(*input, *out)
	case "live-headers":
		err = liveHeaders(*input, *out)
	case "kasada-vm-replay":
		err = kasadaVMReplay(*input, *reference, *at, *out)
	case "live-split-proxy":
		err = liveSplitProxy(os.Getenv("LIVE_SPLIT_LISTEN"), *reference, *out)
	case "live-chrome-oracle":
		err = liveChromeOracle(*scenario, *out)
	case "tl-row-apis":
		err = tlRowAPIs(*input, *reference, *out)
	case "kasada-vm-child":
		err = kasadaVMChild(*input, *out)
	case "kasada-vm-load":
		err = kasadaVMLoad(*input, *out)
	case "tl-row-align":
		err = tlRowAlign(*input, *reference, *out)
	case "netlog-kasada":
		err = netlogKasada(*input, *out)
	case "netlog-bodies":
		err = netlogBodies(*input, *out)
	case "tl-row-attrib":
		err = tlRowAttrib(*input, *reference, *out)
	case "tl-row-diff":
		err = tlRowDiff(*input, *reference, *out)
	case "kasada-fp-inline":
		err = kasadaFPInline(*input, *out)
	case "kasada-tl-response-audit":
		err = kasadaTLResponseAudit(*input, *out)
	case "tl-config-framing":
		err = liveTLConfigFraming(*input, *out)
	case "tl-config-decode":
		err = liveTLDecodeConfig(*input, *out)
	case "tl-key-constant":
		err = liveTLKeyConstant(*input, *out)
	case "tl-capture-check":
		err = tlCaptureCheck(*input, *out)
	case "live-report-roundtrip":
		err = liveReportRoundTrip(*input, *out)
	case "har-cd-search":
		err = harCDSearch(*input, *out, 200)
	case "har-cd-check":
		err = harCDCheck(*input, *out, 10, 2)
	case "har-build":
		err = harBuild(*input, *out)
	case "browser":
		err = browserRun(*input, *out, *scenario)
	case "ast":
		inputs := []string{*input}
		if *compare != "" {
			inputs = append(inputs, *compare)
		}
		err = astRun(inputs, *out)
	case "public-capture":
		err = publicCapture(*out)
	case "coverage":
		err = coverageRun(*input, *out)
	case "unwrap-live":
		err = unwrapLive(*input, *out)
	case "extract-live":
		if *key > 65535 {
			err = fmt.Errorf("handler key outside UTF-16 range")
		} else {
			err = extractLive(*input, *out, *reference, *at, uint16(*key))
		}
	case "profile-live":
		err = profileLive(*input, *reference, *out, *trace)
	case "trace-live":
		err = traceLive(*input, *out)
	case "browser-live":
		err = browserLive(*input, *html, *out, *cdp, *values, *nativeCalls, *entry, *cipherSource, *factoryProbes, *factoryTag)
	case "verify-chunks":
		if *key > 65535 {
			err = fmt.Errorf("handler key outside UTF-16 range")
		} else {
			err = verifyChunks(*input, *reference, *trace, *out, *at, uint16(*key))
		}
	case "crypto-observations":
		err = cryptoObservations(*input, *out)
	case "live-primitives":
		err = livePrimitives(*reference, *out, *compare)
	case "probe-live-primitive-candidates":
		err = livePrimitiveRun(*reference, *out, *compare, true, false)
	case "live-effect-probes":
		err = liveEffectProbes(*reference, *out)
	case "emit-live-effect-catalog":
		err = emitLiveEffectCatalog(*reference, *out)
	case "audit-live-effects":
		err = auditLiveImplementation(*out)
	case "serve-bethington-ghidra":
		err = serveBethingtonGhidra(*input, *out)
	case "bethington-tool":
		err = callBethingtonGhidra(*scenario, *input, *out)
	case "verify-bethington-identity":
		err = verifyBethingtonIdentity(*out, *reference)
	case "verify-native-audit":
		err = verifyNativeImplementationAudit(*out)
	case "live-control-probes":
		err = liveControlProbes(*input, *reference, *out)
	case "emit-live-control-fixture":
		err = emitLiveControlFixture(*reference, *out)
	case "live-plan-inventory":
		err = livePlanInventory(*reference, *out)
	case "live-call-probes":
		err = liveCallProbes(*input, *reference, *out)
	case "live-closure-probes":
		err = liveClosureProbes(*input, *reference, *out)
	case "emit-live-closure-fixture":
		err = emitLiveClosureFixture(*input, *reference, *out)
	case "live-enumeration-probes":
		err = liveEnumerationProbes(*input, *reference, *out)
	case "emit-live-enumeration-fixture":
		err = emitLiveEnumerationFixture(*input, *reference, *out)
	case "live-coercion-probes":
		err = liveCoercionProbes(*input, *reference, *out)
	case "emit-live-coercion-fixture":
		err = emitLiveCoercionFixture(*input, *reference, *out)
	case "live-object-probes":
		err = liveObjectProbes(*input, *reference, *out)
	case "emit-live-object-fixture":
		err = emitLiveObjectFixture(*input, *reference, *out)
	case "live-object-invariants":
		err = liveObjectInvariantProbes(*input, *reference, *out)
	case "emit-live-object-invariants":
		err = emitLiveObjectInvariantFixture(*input, *reference, *out)
	case "live-array-probes":
		err = liveArrayProbes(*input, *reference, *out)
	case "emit-live-array-fixture":
		err = emitLiveArrayFixture(*input, *reference, *out)
	case "live-function-probes":
		err = liveFunctionProbes(*input, *reference, *out)
	case "emit-live-function-fixture":
		err = emitLiveFunctionFixture(*input, *reference, *out)
	case "live-descriptor-probes":
		err = liveDescriptorProbes(*input, *reference, *out)
	case "emit-live-descriptor-fixture":
		err = emitLiveDescriptorFixture(*input, *reference, *out)
	case "live-dispatch-probes":
		err = liveDispatchProbes(*input, *reference, *out, *at)
	case "emit-live-dispatch-fixture":
		err = emitLiveDispatchFixture(*input, *reference, *out)
	case "live-kernel-probes":
		err = liveKernelProbes(*input, *reference, *out)
	case "emit-live-kernel-fixture":
		err = emitLiveKernelFixture(*input, *reference, *out)
	case "live-bootstrap-kernel-probes":
		err = liveBootstrapKernelProbes(*input, *reference, *out, *at)
	case "live-bootstrap-dom-probes":
		err = liveBootstrapKernelHostProbes(*input, *reference, *out, *at, true)
	case "live-bootstrap-iframe-probes":
		err = liveBootstrapIframeProbes(*input, *reference, *out, *at)
	case "live-bootstrap-encoder-probes":
		err = liveBootstrapKernelEnvironmentProbes(*input, *reference, *out, *at, true, true, true, false)
	case "live-bootstrap-fingerprint-probes":
		err = liveBootstrapKernelFingerprintProbes(*input, *reference, *out, *at, true, true, true, true, true)
	case "live-bootstrap-parent-probes":
		err = liveBootstrapKernelEnvironmentProbes(*input, *reference, *out, *at, true, true, true, true)
	case "live-proto-accessor-probes":
		err = liveProtoAccessorProbes(*out)
	case "live-collections-probes":
		err = liveCollectionsProbes(*out)
	case "live-geometry-collect":
		err = liveGeometryCollect(*input, *out)
	case "live-canvas-collect":
		err = liveCanvasCollect(*input, *out)
	case "live-perm-probe":
		err = livePermProbe(*out)
	case "live-tls-fingerprint":
		err = liveTLSFingerprint(*out)
	case "pool-devices":
		err = poolDevices()
	case "phone-tables":
		err = phoneTables(*input, *scenario)
	case "phone-capture":
		err = phoneCapture(*input, *out)
	case "live-proxy-check":
		err = checkLiveProxy(*out)
	case "live-chrome-measure":
		err = liveChromeMeasure(*input, *scenario, *reference, *out)
	case "live-promise-unsettled":
		err = liveUnsettledPromises(*input, *out)
	case "live-detector-telemetry":
		err = liveDetectorTelemetry(*input, *out)
	case "live-delayed-key":
		err = liveDelayedKeySearch(*input, *out)
	case "live-opcode-map":
		err = runLiveOpcodeMap(*input, *out, *at, uint16(*key))
	case "live-opcode-catalog":
		err = runLiveOpcodeCatalog(*input, *out)
	case "live-opcode-audit":
		err = runLiveOpcodeWorkspaceAudit(*input, *out)
	case "live-opcode-all-ips":
		err = runLiveOpcodeAllIPS(*out)
	case "live-opcode-expand-catalog":
		err = runLiveOpcodeExtendCatalog(*input, *reference)
	case "live-bucket-scan":
		{
			when := time.Now()
			if *at != "" {
				if when, err = time.Parse(time.RFC3339Nano, *at); err != nil {
					break
				}
			}
			err = liveBucketScan(*input, *out, when, *entry)
		}
	case "live-profile-markers":
		err = liveProfileMarkers(strings.Split(*input, ","), *out)
	case "live-refetch-ips":
		err = liveRefetchIPS(*input, *scenario, *out)
	case "live904-chrome-tables":
		if err = live904ChromeTables(*input, *out); err == nil {
			err = live904ChromeProtoTables(*input)
		}
	case "live904-clean-realm-probes":
		err = live904CleanRealmProbes(*out)
	case "live904-global-shape-probes":
		err = live904GlobalShapeProbes(*reference, *out)
	case "live-array-extra-probes":
		err = liveArrayExtraProbes(*out)
	case "live-array-sort-probes":
		err = liveArraySortProbes(*out)
	case "live-proto-extra-probes":
		err = liveProtoExtraProbes(*out)
	case "live-match-probes":
		err = liveMatchProbes(*out)
	case "live-error-wording-probes":
		err = liveErrorWordingProbes(*out)
	case "live-typed-string-probes":
		err = liveTypedStringProbes(*out)
	case "live-search-probes":
		err = liveSearchProbes(*out)
	case "missing-live904-builtins":
		err = missingLive904Builtins(*reference, *out, *scenario)
	case "live-math-extra-probes":
		err = liveMathExtraProbes(*out)
	case "live-global-value-probes":
		err = liveGlobalValueProbes(*out)
	case "trace-live904":
		err = traceLive904(*input, *out, *at, *scenario, uint16(*key), *entry)
	case "run-live904-go":
		err = runLive904Go(*input, *reference, *out, *at, *scenario, uint16(*key), *entry)
	case "live904-control-probes":
		err = live904ControlProbes(*reference, *out)
	case "live904-effect-probes":
		err = live904EffectProbes(*reference, *out)
	case "profile-live904":
		err = profileLive904(*input, *reference, *out, *at, uint16(*key))
	case "unwrap-live904":
		err = unwrapLive904(*input, *out, *at, uint16(*key))
	case "verify-live904-frida":
		err = verifyLive904Frida(*input, *reference, *out, *at, uint16(*key))
	case "verify-live904-profile":
		err = verifyLive904Profile(*input, *reference, *out, *at, uint16(*key))
	case "goja-script":
		err = runGojaScriptFile(*input, *out)
	case "live-function-input-probes":
		err = probeLiveFunctionInputs(*input, *reference, *trace, *out)
	case "verify-live-function-module":
		err = verifyLiveFunctionModule(*input, *reference, *out)
	case "live-cipher-module-probes":
		err = liveCipherModuleProbes(*input, *reference, *cipherSource, *out)
	case "emit-live-cipher-module-fixture":
		err = emitLiveCipherModuleFixture(*input, *reference, *out)
	case "import-live-cipher-module-frida":
		err = importLiveHandlerFridaReport(*input, *out, len(liveCipherModuleSpecs[167]))
	case "live-bootstrap-caller-probes":
		err = liveBootstrapCallerProbes(*input, *reference, *trace, *out)
	case "live-caller-sources":
		err = liveCallerSources(*input, *reference, *out, *at)
	case "verify-live-bootstrap-callers":
		err = verifyLiveBootstrapCallers(*trace, *out)
	case "run-live-bootstrap-go":
		err = runLiveBootstrapGo(*input, *reference, *trace, *out, *at)
	case "run-live-bootstrap-dom-go":
		err = runLiveBootstrapHostGo(*input, *reference, *trace, *out, *at, true)
	case "run-live-bootstrap-iframe-go":
		err = runLiveBootstrapProfileGo(*input, *reference, *trace, *out, *at, true, false, true)
	case "run-live-bootstrap-encoder-go":
		err = runLiveBootstrapEnvironmentGo(*input, *reference, *trace, *out, *at, true, false, true, true, false)
	case "run-live-bootstrap-fingerprint-go":
		err = runLiveBootstrapFingerprintGo(*input, *reference, *trace, *out, *at, true, false, true, true, true, true)
	case "run-live-bootstrap-parent-go":
		err = runLiveBootstrapEnvironmentGo(*input, *reference, *trace, *out, *at, true, false, true, true, true)
	case "verify-live-bootstrap-kernel":
		err = verifyLiveBootstrapKernel(*input, *reference, *out)
	case "live-core-probes":
		err = liveCoreProbes(*input, *reference, *out)
	case "emit-live-core-fixture":
		err = emitLiveCoreFixture(*input, *reference, *out)
	case "live-boxing-probes":
		err = liveBoxingProbes(*input, *reference, *out)
	case "emit-live-boxing-fixture":
		err = emitLiveBoxingFixture(*input, *reference, *out)
	case "live-math-probes":
		err = liveMathProbes(*input, *reference, *out)
	case "emit-live-math-fixture":
		err = emitLiveMathFixture(*input, *reference, *out)
	case "fetch-math-sources":
		err = fetchMathSources(*out)
	case "live-regexp-probes":
		err = liveRegExpProbes(*input, *reference, *out)
	case "emit-live-regexp-fixture":
		err = emitLiveRegExpFixture(*input, *reference, *out)
	case "live-global-probes":
		err = liveGlobalProbes(*input, *reference, *out)
	case "emit-live-global-fixture":
		err = emitLiveGlobalFixture(*input, *reference, *out)
	case "live-join-probes":
		err = liveJoinProbes(*input, *reference, *out)
	case "emit-live-join-fixture":
		err = emitLiveJoinFixture(*input, *reference, *out)
	case "live-json-probes":
		err = liveJSONProbes(*input, *reference, *out)
	case "emit-live-json-fixture":
		err = emitLiveJSONFixture(*input, *reference, *out)
	case "live-bind-probes":
		err = liveBindProbes(*input, *reference, *out)
	case "live-reflect-probes":
		err = liveReflectProbes(*input, *reference, *out)
	case "live-binary-probes":
		err = liveBinaryProbes(*input, *reference, *out)
	case "emit-live-binary-fixture":
		err = emitLiveBinaryFixture(*input, *reference, *out)
	case "import-live-binary-frida":
		err = importLiveHandlerFridaReport(*input, *out, len(liveBinarySpecs[167]))
	case "emit-live-reflect-fixture":
		err = emitLiveReflectFixture(*input, *reference, *out)
	case "import-live-reflect-frida":
		err = importLiveReflectFrida(*input, *out)
	case "emit-live-bind-fixture":
		err = emitLiveBindFixture(*input, *reference, *out)
	case "live-json-wrapper-probes":
		err = liveJSONWrapperProbes(*input, *reference, *trace, *out)
	case "run-live-json-wrappers-go":
		err = runLiveBootstrapOptions(*input, *reference, *trace, *out, *at, true, true)
	case "emit-live-call-fixture":
		err = emitLiveCallFixture(*input, *reference, *out)
	case "native-call-probes":
		err = nativeCallProbes(*out)
	case "frame-trace":
		err = traceFrame(*input, *reference, *trace, *out, *at, *frame, *frameEntry)
	case "pjs-cd-probes":
		err = pjsCDProbes(*input, *out)
	case "export-function":
		err = exportRuntimeFunction(*trace, *out, *function)
	case "export-module":
		err = exportRuntimeModule(*trace, *reference, *out)
	case "cipher-probes":
		err = cipherProbes(*reference, *out)
	case "cipher-probes-goja":
		err = cipherProbesGoja(*reference, *compare, *out)
	case "verify-cipher":
		err = verifyCipher(*reference, *compare, *out)
	case "cipher-input-probes":
		err = cipherInputProbes(*reference, *out)
	case "verify-cipher-inputs":
		err = verifyCipherInputs(*trace, *reference, *compare, *out)
	case "inspect-data-factory":
		err = inspectDataFactory(*reference, *out)
	case "verify-data-factory":
		err = verifyDataFactory(*reference, *out)
	default:
		err = fmt.Errorf("choose a -mode listed by -help")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
