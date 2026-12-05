package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

func browserLive(input, htmlPath, out string, useCDP, captureValues, nativeCalls bool, probeEntry int, cipherSource string, factoryProbes bool, factoryTag int) error {
	if useCDP {
		return fmt.Errorf("CDP is disabled by the user's standing instruction; use native Chrome, goja or Babel AST")
	}
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	document, err := os.ReadFile(htmlPath)
	if err != nil {
		return err
	}
	limit := 200000
	if useCDP {
		limit = 10000000
	}
	derived, err := instrumentLive(string(source), limit)
	if err != nil {
		return err
	}
	if nativeCalls {
		if !captureValues {
			return fmt.Errorf("native call experiment requires -values")
		}
		derived, err = instrumentNativeCalls(derived)
		if err != nil {
			return err
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	prelude := liveTracePrelude
	if captureValues {
		prelude += liveValuesPrelude
	}
	if nativeCalls {
		if cipherSource != "" {
			native, err := cipherInputsNativePrelude()
			if err != nil {
				return err
			}
			cipher, err := cipherInputsPrelude(cipherSource)
			if err != nil {
				return err
			}
			prelude += native + cipher
		} else {
			prelude += liveNativePrelude
		}
	} else if cipherSource != "" {
		return fmt.Errorf("cipher-input capture requires -native-calls and -values")
	}
	if probeEntry > 0 {
		if !captureValues {
			return fmt.Errorf("entry probe requires -values")
		}
		prelude += fmt.Sprintf(liveEncoderProbe, probeEntry)
	}
	if factoryProbes {
		if !captureValues || probeEntry != 0 || nativeCalls {
			return fmt.Errorf("data-factory probes require -values, unchanged handlers (no -native-calls), and no -entry probe")
		}
		probe, err := buildDataFactoryProbe(factoryTag)
		if err != nil {
			return err
		}
		prelude += probe
	}
	prelude += `
var __referencePost=fetch.bind(window);
__live.keepSteps=false;
function __liveCheckpoint(){var done=__live.completed.splice(0);if(!done.length)return;var base=__live.stringCursor||0,strings=__live.strings?__live.strings.slice(base):[];__live.stringCursor=base+strings.length;var frames=__live.frames?__live.frames.slice(__live.frameCursor):[];if(__live.frames)__live.frameCursor=__live.frames.length;var sourceBase=__live.functionSourceCursor||0,sources=__live.functionSources?__live.functionSources.slice(sourceBase):[];__live.functionSourceCursor=sourceBase+sources.length;return __referencePost("/checkpoint",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({steps:done,handlers:__live.handlers,total_steps:__live.stepCount,completed_total:__live.completedTotal,chunk_index:++__live.chunkIndex,truncated:__live.truncated,failure:__live.failure,messages:__live.messages,string_base:base,strings:strings,frames:frames,object_count:__live.objectCount,native_calls:__live.nativeCalls?__live.nativeCalls.splice(0):[],native_call_count:__live.nativeCallCount,derived_handlers:__live.compilations||[],binary_captures:__live.binaryCaptures?__live.binaryCaptures.splice(0):[],native_intrinsics:__live.nativeIntrinsics,function_source_base:sourceBase,function_sources:sources,functions:__live.functionRecords?__live.functionRecords.splice(0):[]})}).catch(function(){})}
addEventListener("error",function(e){__live.failure={type:"browser-error",name:e.error&&e.error.name||null,line:e.lineno,column:e.colno}});
addEventListener("unhandledrejection",function(e){__live.rejection={type:typeof e.reason,name:e.reason&&e.reason.name||null}});
addEventListener("message",function(e){if(!__live.messages)__live.messages=[];__live.messages.push({type:typeof e.data,command:typeof e.data==="string"&&e.data.indexOf("KPSDK:")===0?e.data.split(":")[1]:null})});
setTimeout(function(){__liveCheckpoint();__referencePost("/report",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chunked:true,total_steps:__live.stepCount,completed_total:__live.completedTotal,truncated:__live.truncated,failure:__live.failure,rejection:__live.rejection,messages:__live.messages,kpsdk_keys:typeof KPSDK==="object"?Object.keys(KPSDK):[],user_agent:navigator.userAgent})}).then(function(){document.title="Reference captured"})},2000);
`
	if cipherSource != "" {
		const marker = "native_intrinsics:__live.nativeIntrinsics,"
		if strings.Count(prelude, marker) != 1 {
			return fmt.Errorf("cipher-input checkpoint marker absent")
		}
		prelude = strings.Replace(prelude, marker, marker+"cipher_inputs:__live.cipherInputs?__live.cipherInputs.splice(0):[],", 1)
	}
	if err = os.WriteFile(filepath.Join(out, "ips.instrumented.js"), []byte(derived), 0600); err != nil {
		return err
	}
	head := regexp.MustCompile(`(?i)<head[^>]*>`).FindIndex(document)
	if head == nil {
		return fmt.Errorf("challenge HTML has no head element")
	}
	html := string(document[:head[1]]) + "<script>" + prelude + "</script>" + string(document[head[1]:])
	if err = os.WriteFile(filepath.Join(out, "trace-prelude.js"), []byte(prelude), 0600); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "replay.html"), []byte(html), 0600); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var mu sync.Mutex
	requests := []map[string]any{}
	captured := false
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		endpoint := filepath.Base(r.URL.Path)
		if r.URL.Path == "/report" || r.URL.Path == "/checkpoint" || r.URL.Path == "/probe" {
			b, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 100<<20))
			if readErr != nil || !json.Valid(b) {
				http.Error(w, "invalid trace", 400)
				return
			}
			name := "browser-trace.json"
			if r.URL.Path == "/probe" {
				name = "probe-results.json"
			}
			if r.URL.Path == "/checkpoint" {
				var meta struct {
					Total int `json:"total_steps"`
					Chunk int `json:"chunk_index"`
				}
				if json.Unmarshal(b, &meta) != nil || meta.Total <= 0 {
					http.Error(w, "invalid checkpoint", 400)
					return
				}
				if err := os.MkdirAll(filepath.Join(out, "chunks"), 0700); err != nil {
					http.Error(w, "cannot save checkpoint", 500)
					return
				}
				name = filepath.Join("chunks", fmt.Sprintf("checkpoint-%08d.json", meta.Chunk))
			}
			if err := os.WriteFile(filepath.Join(out, name), b, 0600); err != nil {
				http.Error(w, "cannot save trace", 500)
				return
			}
			mu.Lock()
			if r.URL.Path == "/report" {
				captured = true
			}
			mu.Unlock()
			w.WriteHeader(204)
			return
		}
		var bodyBytes int64
		bodyHash := ""
		if r.Body != nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
			bodyBytes = int64(len(b))
			if len(b) > 0 {
				bodyHash = digest(b)
				if endpoint == "tl" {
					if err := os.WriteFile(filepath.Join(out, "tl-request-body.bin"), b, 0600); err != nil {
						http.Error(w, "cannot retain controlled body", 500)
						return
					}
				}
			}
		}
		mu.Lock()
		requests = append(requests, map[string]any{"utc": time.Now().UTC().Format(time.RFC3339Nano), "method": r.Method, "endpoint": endpoint, "body_bytes": bodyBytes, "body_sha256": bodyHash})
		mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; frame-src 'self' blob: data:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'")
		if endpoint == "ips.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, derived)
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, html)
			return
		}
		if endpoint == "tl" {
			w.Header().Set("x-kpsdk-ct", "REFERENCE_ONLY_CT")
			w.Header().Set("x-kpsdk-st", "1792085995000")
			w.Header().Set("x-kpsdk-cr", "nosp")
			w.WriteHeader(200)
			return
		}
		http.Error(w, "controlled offline fixture", 503)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	profile, err := os.MkdirTemp(out, "chrome-profile-")
	if err != nil {
		return err
	}
	profile, _ = filepath.Abs(profile)
	defer os.RemoveAll(profile)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	var run toolRun
	var captureErr error
	if useCDP {
		captureErr = captureOwnedCDP("http://"+listener.Addr().String()+"/", out)
	} else {
		run = execute(ctx, filepath.Join(out, "chrome.log"), chromeForTestingPath(), "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-sync", "--disable-extensions", "--disable-quic", "--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--user-data-dir="+profile, "--virtual-time-budget=10000", "--dump-dom", "http://"+listener.Addr().String()+"/")
	}
	mu.Lock()
	err = writeJSON(filepath.Join(out, "server-requests.json"), requests)
	didCapture := captured
	if useCDP && captureErr == nil {
		didCapture = true
	}
	mu.Unlock()
	if err != nil {
		return err
	}
	manifest := map[string]any{"source_sha256": digest(source), "html_sha256": digest(document), "derived_sha256": digest([]byte(derived)), "run": run, "captured": didCapture, "step_limit": limit, "owned_cdp": useCDP, "limitations": []string{"Original live ips.js and newly fetched challenge HTML are replayed together on loopback; this is a controlled derived experiment, not the original production session.", "CSP blocks external connections; unhandled local endpoints return HTTP 503. Browser and server completion dependencies remain explicit.", "The early page report uses a 2000ms page timer; owned CDP additionally observes 15 seconds of wall time. Neither report alone establishes application completion."}}
	manifest["native_call_hooks"] = nativeCalls
	manifest["primitive_value_capture"] = captureValues
	manifest["synthetic_entry_probe"] = probeEntry
	manifest["cipher_input_capture"] = cipherSource != ""
	manifest["synthetic_data_factory_probes"] = factoryProbes
	if factoryProbes {
		manifest["data_factory_tag"] = factoryTag
	}
	manifest["prelude_sha256"] = digest([]byte(prelude))
	manifest["replay_html_sha256"] = digest([]byte(html))
	if err = writeJSON(filepath.Join(out, "manifest.json"), manifest); err != nil {
		return err
	}
	if captureErr != nil {
		return captureErr
	}
	if !didCapture {
		return fmt.Errorf("browser trace was not saved; inspect private Chrome log")
	}
	return nil
}

const liveEncoderProbe = `
setTimeout(function(){var entry=%d,fn=__live.entryFunctions.get(entry),results=[];if(!fn){__referencePost("/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({entry:entry,missing:true})});return}
var inputs=[[],[1],[1,2,3],{a:1},{text:"abc"},{text:"é"},{text:"😀"},[1,2,3]];
for(var i=0;i<inputs.length;i++){__live.probeActive=i;try{var value=Reflect.apply(fn,undefined,[inputs[i]]),bytes=[];if(typeof value==="string"){for(var j=0;j<value.length;j++)bytes.push(value.charCodeAt(j));results.push({index:i,input:inputs[i],return_type:"string",result_units:bytes,result_utf16_length:value.length,matches_json:value===JSON.stringify(inputs[i])});continue}if(!Array.isArray(value)){results.push({index:i,input:inputs[i],return_type:typeof value,is_array:false});continue}for(var j=0;j<value.length;j++){var desc=__liveOwnDescriptor(value,String(j));if(!desc||!("value"in desc))throw new Error("probe result has a non-data element");bytes.push(desc.value)}results.push({index:i,input:inputs[i],is_array:true,result:bytes})}catch(error){results.push({index:i,input:inputs[i],error_name:error&&error.name||null})}finally{__live.probeActive=undefined}}
__referencePost("/probe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({entry:entry,synthetic:true,results:results})})},6000);
`

// chromeForTestingPath is the Chrome binary the ips-browser research mode runs.
// Set CHROME_BIN; the default is the usual macOS Chrome for Testing install.
func chromeForTestingPath() string {
	if bin := os.Getenv("CHROME_BIN"); bin != "" {
		return bin
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local/share/chrome-for-testing/152.0.7977.82/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing")
}
