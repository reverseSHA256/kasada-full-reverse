package main

// Temporary read-only audit harness. It reuses the actual fixture installers;
// it does not generate headers, make network requests, or change solver logic.
import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestManualBoundaryAudit20261021(t *testing.T) {
	dir, out := os.Getenv("BOUNDARY_AUDIT_CAPTURE"), os.Getenv("BOUNDARY_AUDIT_OUT")
	if dir == "" || out == "" {
		t.Skip("explicit private capture/output paths required")
	}
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	r.Now = func() float64 { return float64(time.Now().UnixMilli()) }
	if _, err = installLive904Fixtures(r); err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	get := func(v vm.LiveValue, key string) vm.LiveValue {
		if v.Object == nil {
			return vm.LivePrimitive(vm.Undefined())
		}
		value, err := v.Object.Get(str(key))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	call := func(receiver vm.LiveValue, key string, args ...vm.LiveValue) vm.LiveValue {
		fn, ok := get(receiver, key).Object.(vm.LiveCallable)
		if !ok {
			t.Fatalf("%s is not callable", key)
		}
		value, err := fn.Call(receiver, args)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	wire := func(v vm.LiveValue) any {
		if v.Object != nil {
			return "object"
		}
		if v.Symbol != nil {
			return "symbol"
		}
		switch v.Primitive.Kind {
		case vm.KindString:
			return v.Primitive.Str
		case vm.KindNumber:
			return v.Primitive.Num
		case vm.KindBoolean:
			return v.Primitive.Bool
		case vm.KindNull:
			return nil
		default:
			return "undefined"
		}
	}
	global := vm.LiveValue{Object: r.Global}
	nav, screen := get(global, "navigator"), get(global, "screen")
	runtime := map[string]any{}
	for _, key := range []string{"userAgent", "platform", "hardwareConcurrency", "language", "webdriver"} {
		runtime[key] = wire(get(nav, key))
	}
	languages := get(nav, "languages")
	languageValues := []any{}
	for i := 0; i < int(get(languages, "length").Primitive.Num); i++ {
		languageValues = append(languageValues, wire(get(languages, fmt.Sprint(i))))
	}
	runtime["languages"] = languageValues
	for _, key := range []string{"innerWidth", "outerWidth", "outerHeight"} {
		runtime[key] = wire(get(global, key))
	}
	runtime["screenWidth"], runtime["screenHeight"] = wire(get(screen, "width")), wire(get(screen, "height"))
	format := call(get(global, "Intl"), "DateTimeFormat")
	runtime["timeZone"] = wire(get(call(format, "resolvedOptions"), "timeZone"))
	date, err := get(global, "Date").Object.(vm.LiveConstructable).Construct(nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime["timezoneOffset"] = wire(call(date, "getTimezoneOffset"))
	canvas := call(get(global, "document"), "createElement", str("canvas"))
	gl := call(canvas, "getContext", str("webgl"))
	runtime["rawRenderer"] = wire(call(gl, "getParameter", vm.LivePrimitive(vm.Number(37446))))
	call(gl, "getExtension", str("WEBGL_debug_renderer_info"))
	runtime["renderer"] = wire(call(gl, "getParameter", vm.LivePrimitive(vm.Number(37446))))
	runtime["documentReferrer"] = wire(get(get(global, "document"), "referrer"))
	automation := []string{}
	keys, err := r.Global.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if key.Symbol == nil {
			s := strings.ToLower(key.Primitive.Str)
			if strings.HasPrefix(s, "cdc_") || strings.HasPrefix(s, "__playwright") || strings.HasPrefix(s, "__webdriver") {
				automation = append(automation, key.Primitive.Str)
			}
		}
	}
	runtime["automationOwnNames"] = automation
	if owner, ok := nav.Object.(vm.LiveOwnPropertyObject); ok {
		_, found, e := owner.OwnProperty(str("webdriver"))
		if e != nil {
			t.Fatal(e)
		}
		runtime["webdriverOwn"] = found
	}
	for object, depth := nav, 0; object.Object != nil && depth < 8; depth++ {
		if owner, ok := object.Object.(vm.LiveOwnPropertyObject); ok {
			p, found, e := owner.OwnProperty(str("webdriver"))
			if e != nil {
				t.Fatal(e)
			}
			if found {
				runtime["webdriverDescriptorDepth"] = depth
				runtime["webdriverAccessor"] = p.Accessor
				if p.Getter.Object != nil {
					fn := get(get(get(global, "Function"), "prototype"), "toString").Object.(vm.LiveCallable)
					source, e := fn.Call(p.Getter, nil)
					if e != nil {
						t.Fatal(e)
					}
					runtime["webdriverGetterLooksNative"] = strings.Contains(source.Primitive.Str, "[native code]")
				}
				break
			}
		}
		parent, ok := object.Object.(vm.LivePrototypeObject)
		if !ok {
			break
		}
		object, err = parent.GetPrototypeOf()
		if err != nil {
			t.Fatal(err)
		}
	}
	readJSON := func(path string, into any) {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(b, into); e != nil {
			t.Fatal(e)
		}
	}
	var fpHeaders, tlHeaders http.Header
	readJSON(filepath.Join(dir, "fp-headers.json"), &fpHeaders)
	readJSON(filepath.Join(dir, "tl-headers.json"), &tlHeaders)
	var requests []struct {
		URL      string
		Headers  map[string]string
		BodyFile string `json:"body_file"`
	}
	readJSON(filepath.Join(dir, "vm", "tl-requests.json"), &requests)
	var solve struct {
		Steps []struct {
			Name, URL   string
			Status      int
			ResponseLen int    `json:"response_len"`
			PostCT      bool   `json:"uses_post_tl_ct"`
			PriorProbes int    `json:"prior_fp_probe_count"`
			Started     string `json:"started_at"`
			Observed    string `json:"observed_at"`
		}
	}
	readJSON(filepath.Join(dir, "solve.json"), &solve)
	var request map[string]string
	for _, s := range requests {
		if strings.HasSuffix(s.URL, "/tl") {
			request = s.Headers
		}
	}
	if request == nil {
		t.Fatal("no captured TL request")
	}
	continuity := map[string]any{"initial_ct_present": fpHeaders.Get("x-kpsdk-ct") != "", "tl_ct_equals_initial_fp_ct": request["x-kpsdk-ct"] == fpHeaders.Get("x-kpsdk-ct"), "tl_ct_length": len(request["x-kpsdk-ct"]), "tl_version": request["x-kpsdk-v"], "tl_response_rotated_ct": tlHeaders.Get("x-kpsdk-ct") != "" && tlHeaders.Get("x-kpsdk-ct") != request["x-kpsdk-ct"]}
	for _, s := range solve.Steps {
		switch s.Name {
		case "fp":
			u, e := url.Parse(s.URL)
			if e != nil {
				t.Fatal(e)
			}
			continuity["fp_query_version"] = u.Query().Get("x-kpsdk-v")
			continuity["version_matches_query"] = u.Query().Get("x-kpsdk-v") == request["x-kpsdk-v"]
		case "fp-recheck-signed":
			continuity["recheck_uses_post_tl_ct"] = s.PostCT
			continuity["prior_fp_probe_count"] = s.PriorProbes
		}
	}
	trace, e := os.ReadFile(filepath.Join(dir, "cloudflare-trace.body"))
	if e != nil {
		t.Fatal(e)
	}
	geo := map[string]any{"per_leg_ip_stability_verified": false}
	for _, line := range strings.Split(string(trace), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && (k == "loc" || k == "tls" || k == "http") {
			geo[k] = v
		}
	}
	_, proxyErr := liveProxyFromEnv()
	proxy := map[string]any{"audit_process_live_proxy_configured": strings.TrimSpace(os.Getenv("LIVE_PROXY")) != "", "audit_process_proxy_config_valid": proxyErr == nil, "per_leg_proxy_path_recorded_in_live_run": false}
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		proxy[name+"_present_in_audit_process"] = os.Getenv(name) != ""
	}
	var vmReport map[string]any
	readJSON(filepath.Join(dir, "vm", "run904-go.json"), &vmReport)
	limits := map[string]any{}
	for _, key := range []string{"error", "timer_error", "forced_parked", "declared_proto_stubs", "second_realm", "media_unmeasured", "canvas_unmeasured_reads", "unrecognised_worker_sources", "digest_input_lengths"} {
		limits[key] = vmReport[key]
	}
	report := map[string]any{"capture": dir, "purpose": "Read-only boundary audit; no network calls or solver fixes", "runtime_fixture": runtime, "session_continuity": continuity, "trace_observation": geo, "proxy_scope": proxy, "declared_accept_language": liveChromeAcceptLanguage, "declared_client_hints": liveChromeClientHints(), "vm_limits": limits}
	b, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(out, append(b, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
}
