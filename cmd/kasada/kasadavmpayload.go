package main

// Session inputs for the pure-Go VM. These are the document and network
// responses fetched in the current solve, never a captured browser payload.
import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveFPSessionInput struct {
	PageURL, ScriptURL, InlineScript, MCToken, InnerHTML, TraceBody string
	Scripts                                                         []vm.FPScriptElement
	// ScriptColumnBase is how far into the running script the source we hold
	// begins, in UTF-16 units. An inline delivery (sso) puts the challenge in
	// the /fp document's <script> text after a bootstrap prefix, and
	// ParseFPDocument hands us only the part from KPSDK.scriptStart on — but
	// V8 numbers stack columns from the start of the whole script element, so
	// the prefix it dropped still counts. A separate ips.js (twitch) has no
	// prefix and this is 0. Measured against real Chrome on sso: 356
	// (remaining.md §11.81).
	ScriptColumnBase int
}

// The research fixture stack is process-local and already serial. Save and
// restore this input and the location map around each run.
var liveFPSession *liveFPSessionInput

// kasadaInlineScript returns the body of the first `<script>` element, the same
// match as `(?s)<script>(.*?)</script>`: if no `</script>` follows the first
// opener, none follows a later one either. A string scan, because the sso
// document is ~575 KB and the lazy regexp walked it twice per solve.
func kasadaInlineScript(document string) (string, bool) {
	start := strings.Index(document, "<script>")
	if start < 0 {
		return "", false
	}
	body := document[start+len("<script>"):]
	end := strings.Index(body, "</script>")
	if end < 0 {
		return "", false
	}
	return body[:end], true
}

// kasadaFPBootstrap reports the MC handshake token the /fp document carries,
// whether it carried one at all, and whether the document can be run.
//
// The handshake is the challenge frame's `postMessage('KPSDK:MC:…')` and it is
// where the x-kpsdk-im token comes from. It is NOT always served: on
// 2026-10-22 the sso /fp 429 document (588,620 bytes, evidence
// freshjar-sso-1/fp.body) arrived with the challenge inlined as before and no
// postMessage and no `KPSDK:` token anywhere in it, where the same deployment's
// document hours earlier had one. Requiring it meant the solve aborted at the
// document and never posted /tl, so its absence is now recorded and the run
// continues with an empty token rather than a guessed one.
//
// What a document must still have is an inline KPSDK bootstrap script: that is
// the text the realm executes.
func kasadaFPBootstrap(document string, fp vm.FPDocument) (token string, present, usable bool) {
	if len(fp.MCFields) > 0 {
		token = strings.Join(fp.MCFields, ":")
		present = true
	}
	_, usable = kasadaInlineScript(document)
	return token, present, usable
}

// liveProfileCandidates returns the profile to decode this delivery with. A
// table profile is used when one matches; otherwise the constants are read
// from the served source, which yields several candidates differing only in
// the four operand tags that cannot be read mechanically. Every live fetch
// re-randomizes those constants, so the derived path is the normal one.
func liveProfileCandidates(source string) (vm.LiveDecoderProfile, []vm.LiveDecoderProfile, error) {
	if profile, err := vm.DetectLiveDecoderProfile(source); err == nil {
		return profile, []vm.LiveDecoderProfile{profile}, nil
	}
	derived, err := vm.DeriveLiveDecoderProfile(source)
	if err != nil {
		return vm.LiveDecoderProfile{}, nil, err
	}
	return derived[0], derived, nil
}

// liveRunTLCandidates runs the program under each candidate and keeps the one
// that posts a /tl body. With one candidate it runs once and reports nothing
// chosen, so a table-matched delivery behaves exactly as before.
//
// A probe must finish the synchronous startup. Wrong assignments may run forever
// without throwing, so merely reaching an instruction count is not evidence for
// an assignment. Budget-limited candidates are retried at larger bounds if none
// of the completed startups yields a payload.
func liveRunTLCandidates(sourcePath, out string, at time.Time, key uint16,
	candidates []vm.LiveDecoderProfile, meta map[string]any) ([]liveCapturedXHR, *vm.LiveDecoderProfile, error) {
	attempts := []map[string]any{}
	defer func() {
		meta["candidate_runs"] = attempts
		if os.Getenv("LIVE_VM_UNPLANNED") != "" {
			for _, a := range attempts {
				raw, _ := json.Marshal(a)
				fmt.Fprintf(os.Stderr, "ATTEMPT %s\n", raw)
			}
		}
	}()
	tlRequests := func() []liveCapturedXHR {
		found := []liveCapturedXHR{}
		for _, request := range liveCapturedXHRs {
			if strings.HasSuffix(request.URL, "/tl") {
				found = append(found, request)
			}
		}
		return found
	}
	fullTrace := os.Getenv("LIVE_VM_FULL_TRACE") != "" || os.Getenv("LIVE904_WINDOW") != "" ||
		os.Getenv("LIVE904_FIND") != "" || os.Getenv("LIVE904_PROMISES") != "" ||
		os.Getenv("LIVE904_GENERATORS") != "" || os.Getenv("LIVE904_WITNESS") != ""
	run := func(candidate *vm.LiveDecoderProfile, dir string, limit int, probe bool) error {
		previousProfile, previousQuiet, previousProbe := liveProfileOverride, liveSuppressTrace, liveProbeOnly
		liveProfileOverride, liveSuppressTrace, liveProbeOnly = candidate, !fullTrace, probe
		defer func() {
			liveProfileOverride, liveSuppressTrace, liveProbeOnly = previousProfile, previousQuiet, previousProbe
		}()
		// LIVE_VM_STACKDUMP=<seconds>: a candidate that outlives the step
		// limit is stuck in a host call; dump every goroutine and exit.
		if secs, err := time.ParseDuration(os.Getenv("LIVE_VM_STACKDUMP") + "s"); err == nil && secs > 0 {
			watchdog := time.AfterFunc(secs, func() {
				if f, err := os.Create(filepath.Join(out, "stuck-stacks.txt")); err == nil {
					fmt.Fprintf(f, "candidate tags %+v\n", candidate.Tags)
					pprof.Lookup("goroutine").WriteTo(f, 2)
					f.Close()
				}
				os.Exit(3)
			})
			defer watchdog.Stop()
		}
		return runLive904Go(sourcePath, "", dir, at.Format(time.RFC3339Nano), "fingerprint", key, limit)
	}
	// Child of liveRunTLCandidatesParallel: run exactly one candidate.
	if only := os.Getenv("LIVE_VM_ONLY_CANDIDATE"); only != "" {
		i, convErr := strconv.Atoi(only)
		if convErr != nil || i < 0 || i >= len(candidates) {
			return nil, nil, fmt.Errorf("LIVE_VM_ONLY_CANDIDATE %q out of range", only)
		}
		candidate := candidates[i]
		if err := run(&candidate, filepath.Join(out, "vm"), 1500000, false); err != nil {
			return nil, nil, err
		}
		if found := tlRequests(); len(found) == 1 && len(found[0].Body) >= 10 {
			return found, &candidate, nil
		}
		return nil, nil, fmt.Errorf("candidate %d posted no /tl body", i)
	}
	// Evaluated tags (liveopaque.go): the reader's own arms say which
	// candidate is right, so run only that one, in-process. Falls through to
	// the search below if it does not post /tl. LIVE_VM_EVAL_TAGS=off skips it.
	if os.Getenv("LIVE_VM_EVAL_TAGS") != "off" && len(candidates) > 1 {
		if src, readErr := os.ReadFile(sourcePath); readErr == nil {
			if evaluated, ok := vm.LiveEvaluatedProfile(string(src), candidates); ok {
				attempt := map[string]any{"evaluated": true, "tags": fmt.Sprintf("%+v", evaluated.Tags)}
				attempts = append(attempts, attempt)
				began := time.Now()
				fullErr := run(&evaluated, filepath.Join(out, "vm"), 4000000, false)
				attempt["full_ms"] = time.Since(began).Milliseconds()
				if fullErr == nil {
					if found := tlRequests(); len(found) == 1 && len(found[0].Body) >= 10 {
						return found, &evaluated, nil
					}
				} else {
					attempt["full_error"] = fullErr.Error()
				}
			}
		}
	}
	if n, _ := strconv.Atoi(os.Getenv("LIVE_VM_PARALLEL")); n > 0 && len(candidates) > 1 {
		return liveRunTLCandidatesParallel(out, candidates, n, meta)
	}
	if len(candidates) == 1 {
		if err := run(nil, filepath.Join(out, "vm"), 4000000, false); err != nil {
			return nil, nil, err
		}
		found := tlRequests()
		if len(found) != 1 || len(found[0].Body) < 10 {
			return nil, nil, fmt.Errorf("fresh VM emitted %d TL requests; expected one binary payload",
				len(found))
		}
		return found, nil, nil
	}
	// The winning candidate is a property of the build, not the session, and
	// probing the losers first cost ~8 s between /fp and /tl where Chrome
	// posts after ~1.3 s (§11.71). Try the remembered winner first with one
	// full run; fall back to probing on a miss.
	cachePath := liveCandidateCachePath()
	if remembered, ok := liveCandidateCacheLoad(cachePath); ok {
		for i := range candidates {
			if fmt.Sprintf("%+v", candidates[i]) != remembered {
				continue
			}
			candidate := candidates[i]
			attempt := map[string]any{"index": i, "cached": true}
			attempts = append(attempts, attempt)
			began := time.Now()
			fullErr := run(&candidate, filepath.Join(out, "vm"), 4000000, false)
			attempt["full_ms"] = time.Since(began).Milliseconds()
			if fullErr == nil {
				if found := tlRequests(); len(found) == 1 && len(found[0].Body) >= 10 {
					return found, &candidate, nil
				}
			} else {
				attempt["full_error"] = fullErr.Error()
			}
			break
		}
	}
	// Direct pass: each candidate gets one full run. Wrong assignments throw
	// within ~10k steps (~0.25 s); the right one posts /tl. This drops the
	// probe-then-rerun of the winner (~2 s) from the /fp → /tl gap. Anything
	// unresolved falls through to the budgeted probe loop below.
	var firstFound []liveCapturedXHR
	var firstCandidate *vm.LiveDecoderProfile
	for i := range candidates {
		candidate := candidates[i]
		attempt := map[string]any{"index": i, "direct": true}
		attempts = append(attempts, attempt)
		began := time.Now()
		fullErr := run(&candidate, filepath.Join(out, "vm"), 1500000, false)
		attempt["full_ms"] = time.Since(began).Milliseconds()
		if fullErr != nil {
			attempt["full_error"] = fullErr.Error()
			continue
		}
		if found := tlRequests(); len(found) == 1 && len(found[0].Body) >= 10 {
			// LIVE_VM_ALL_CANDIDATES=1 keeps going, so the run reports every
			// assignment that reaches /tl (research: a wrong null/undefined or
			// true/false pairing can still post a body with wrong rows).
			if os.Getenv("LIVE_VM_ALL_CANDIDATES") != "" {
				attempt["tl_bytes"] = len(found[0].Body)
				attempt["tags"] = fmt.Sprintf("%+v", candidate.Tags)
				if firstFound == nil {
					firstFound, firstCandidate = found, &candidate
				}
				continue
			}
			liveCandidateCacheStore(cachePath, fmt.Sprintf("%+v", candidate))
			return found, &candidate, nil
		}
	}
	if firstFound != nil {
		return firstFound, firstCandidate, nil
	}
	probeDir := filepath.Join(out, "profile-probe")
	defer func() { _ = os.RemoveAll(probeDir) }()
	probed, survivors := 0, 0
	pending := make([]int, len(candidates))
	for i := range pending {
		pending[i] = i
	}
	for _, budget := range []int{500000, 2000000, 4000000} {
		retry := []int{}
		for _, i := range pending {
			candidate := candidates[i]
			probed++
			attempt := map[string]any{"index": i, "probe_budget": budget}
			attempts = append(attempts, attempt)
			began := time.Now()
			probeErr := run(&candidate, probeDir, budget, true)
			attempt["probe_ms"] = time.Since(began).Milliseconds()
			if probeErr != nil {
				attempt["probe_error"] = probeErr.Error()
				continue
			}
			outcome, err := liveProbeOutcome(probeDir)
			if err != nil {
				return nil, nil, err
			}
			attempt["probe_steps"], attempt["sync_completed"] = outcome.Steps, outcome.SyncCompleted
			attempt["probe_error"], attempt["probe_timer_error"] = outcome.Error, outcome.TimerError
			if !outcome.SyncCompleted {
				if strings.Contains(outcome.Error, "instruction limit exceeded") {
					retry = append(retry, i)
				}
				continue
			}
			if outcome.TimerError != "" && !strings.Contains(outcome.TimerError, "instruction limit exceeded") {
				continue
			}
			survivors++
			began = time.Now()
			fullErr := run(&candidate, filepath.Join(out, "vm"), 4000000, false)
			attempt["full_ms"] = time.Since(began).Milliseconds()
			if fullErr != nil {
				attempt["full_error"] = fullErr.Error()
				continue
			}
			attempt["tl_requests"] = len(tlRequests())
			if found := tlRequests(); len(found) == 1 && len(found[0].Body) >= 10 {
				liveCandidateCacheStore(cachePath, fmt.Sprintf("%+v", candidate))
				return found, &candidate, nil
			}
		}
		pending = retry
		if len(pending) == 0 {
			break
		}
	}
	if survivors == 0 {
		return nil, nil, fmt.Errorf("none of the %d derived decoder candidates ran the served program",
			probed)
	}
	return nil, nil, fmt.Errorf("%d of %d derived decoder candidates ran the program but none posted a /tl body",
		survivors, probed)
}

type liveProbeResult struct {
	Steps         int    `json:"steps"`
	Error         string `json:"error"`
	TimerError    string `json:"timer_error"`
	SyncCompleted bool   `json:"sync_completed"`
}

func liveProbeOutcome(dir string) (liveProbeResult, error) {
	var report liveProbeResult
	raw, err := os.ReadFile(filepath.Join(dir, "run904-go.json"))
	if err != nil {
		return report, err
	}
	if err = json.Unmarshal(raw, &report); err != nil {
		return report, err
	}
	return report, nil
}

func kasadaVMPayload(sourcePath, pageURL, scriptURL, document, traceBody, out string, at time.Time, fp vm.FPDocument) ([]byte, map[string]string, map[string]any, error) {
	meta := map[string]any{"generator": "pure-go-vm", "source": sourcePath}
	began := time.Now()
	defer func() { meta["elapsed_ms"] = time.Since(began).Milliseconds() }()
	// Optional CPU evidence is produced by Go itself; no external runtime is
	// involved. Keep it beside the other private artifacts for this run.
	if os.Getenv("LIVE_VM_CPU_PROFILE") != "" {
		if err := os.MkdirAll(out, 0700); err != nil {
			return nil, nil, meta, err
		}
		profileFile, err := os.OpenFile(filepath.Join(out, "vm-cpu.pprof"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return nil, nil, meta, err
		}
		if err = pprof.StartCPUProfile(profileFile); err != nil {
			_ = profileFile.Close()
			return nil, nil, meta, err
		}
		defer func() { pprof.StopCPUProfile(); _ = profileFile.Close() }()
	}
	if os.Getenv("LIVE_VM_MEM_PROFILE") != "" {
		defer func() {
			if f, err := os.Create(filepath.Join(out, "vm-allocs.pprof")); err == nil {
				_ = pprof.Lookup("allocs").WriteTo(f, 0)
				_ = f.Close()
			}
		}()
	}
	// The realm's zone follows the exit this solve runs through, read out of
	// the Cloudflare trace the chain already fetched (livezonefromexit.go). A
	// session exiting in Jordan used to report India in all three readings.
	// The previous zone is restored so an in-process caller is not left on
	// another solve's exit.
	previousZone := liveActiveZone
	defer func() { liveActiveZone = previousZone }()
	meta["exit_zone_applied"] = liveApplyExitZone(traceBody)
	meta["exit_zone"] = liveActiveZone.zone
	meta["exit_zone_name"] = liveActiveZone.name
	meta["exit_zone_offset_minutes"] = liveActiveZone.offsetMinutes

	previousSession, previousLocation := liveFPSession, bootstrapBrowserFixture["location"]
	defer func() {
		liveFPSession = previousSession
		bootstrapBrowserFixture["location"] = previousLocation
	}()
	mcToken, mcPresent, usable := kasadaFPBootstrap(document, fp)
	meta["mc_handshake_present"] = mcPresent
	if !usable {
		return nil, nil, meta, fmt.Errorf("fresh FP document has no inline KPSDK bootstrap script")
	}
	inline, _ := kasadaInlineScript(document)
	if fp.BootstrapSource != "" {
		inline = fp.BootstrapSource
	}
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil, nil, meta, err
	}
	// The observed challenge omits head/body tags in its served bytes; a
	// browser inserts them. Preserve the fresh script text and attributes.
	markup := strings.TrimSpace(document)
	if i := strings.Index(markup, "<html"); i >= 0 {
		start := strings.Index(markup[i:], ">") + i + 1
		end := strings.LastIndex(markup, "</html>")
		if start <= i || end < start {
			return nil, nil, meta, fmt.Errorf("unsupported FP HTML document structure")
		}
		markup = markup[start:end]
	} else {
		markup = "<head></head><body>" + markup + "</body>"
	}
	liveFPSession = &liveFPSessionInput{PageURL: pageURL, ScriptURL: scriptURL,
		InlineScript: inline, MCToken: mcToken,
		InnerHTML: markup, TraceBody: traceBody, Scripts: fp.Scripts,
		ScriptColumnBase: liveUTF16Len(fp.BootstrapSource)}
	fields, ok := liveURLFields(pageURL, "")
	if !ok {
		return nil, nil, meta, fmt.Errorf("unsupported FP page URL")
	}
	location := map[string]any{}
	for k, v := range fields {
		location[k] = v
	}
	location["origin"] = u.Scheme + "://" + u.Host
	bootstrapBrowserFixture["location"] = location
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, nil, meta, err
	}
	stage := time.Now()
	profile, candidates, err := liveProfileCandidates(string(source))
	meta["profile_derivation_ms"] = time.Since(stage).Milliseconds()
	if err != nil {
		return nil, nil, meta, err
	}
	// The delayed handler key is recovered from the encrypted pool, which no
	// operand tag touches, so it is the same for every candidate.
	stage = time.Now()
	keys, err := vm.BruteForceLiveDelayedKey(string(source), profile)
	meta["handler_key_ms"] = time.Since(stage).Milliseconds()
	if err != nil || len(keys) != 1 {
		return nil, nil, meta, fmt.Errorf("fresh handler key: candidates=%d: %v", len(keys), err)
	}
	meta["build"], meta["handler_key"] = profile.Build, keys[0]
	meta["profile_candidates"] = len(candidates)
	if os.Getenv("LIVE_VM_UNPLANNED") != "" {
		fmt.Fprintf(os.Stderr, "BRUTEFORCED delayed key=%d build=%s candidates=%d\n",
			keys[0], profile.Build, len(candidates))
	}
	if os.Getenv("LIVE_VM_PARALLEL") != "" && os.Getenv("LIVE_VM_ONLY_CANDIDATE") == "" {
		if err = kasadaWriteVMChildSpec(out, sourcePath, pageURL, scriptURL, document, traceBody, at, fp.Version); err != nil {
			return nil, nil, meta, err
		}
	}
	stage = time.Now()
	requests, chosen, err := liveRunTLCandidates(sourcePath, out, at, keys[0], candidates, meta)
	meta["candidate_selection_ms"] = time.Since(stage).Milliseconds()
	for k, v := range liveRunPhases {
		meta["run_"+k] = v
	}
	if err != nil {
		return nil, nil, meta, err
	}
	if chosen != nil {
		meta["profile_source"] = "derived from the served source"
		meta["profile_tags"] = map[string]any{"string": chosen.Tags.String, "double": chosen.Tags.Double,
			"null": chosen.Tags.Null, "undefined": chosen.Tags.Undefined,
			"true": chosen.Tags.True, "false": chosen.Tags.False}
		profile = *chosen
	} else {
		meta["profile_source"] = "known table profile"
	}
	request := requests[0]
	// The version the request carries must name the build whose bytecode
	// produced it. The FP document is the authority when it declares a version;
	// the captured SSO document does not, so the comparison falls back to the
	// build DetectLiveDecoderProfile read out of the served source, which is
	// the stronger of the two statements rather than a relaxation of it.
	declared := fp.Version
	if declared == "" {
		declared = profile.Build
	}
	if request.Headers["x-kpsdk-ct"] == "" || request.Headers["x-kpsdk-v"] != declared {
		return nil, nil, meta, fmt.Errorf("VM request lacks ct or disagrees with the served build: "+
			"header %q, expected %q", request.Headers["x-kpsdk-v"], declared)
	}
	meta["body_bytes"], meta["body_sha256"] = len(request.Body), digest(request.Body)
	meta["script_uid_equals_tl_ct"] = request.Headers["x-kpsdk-ct"] == fp.UID
	meta["mc_im_equals_tl_im"] = len(fp.MCFields) > 0 && request.Headers["x-kpsdk-im"] == fp.MCFields[0]
	meta["version_match"], meta["version_source"] = true, "fp document"
	if fp.Version == "" {
		meta["version_source"] = "served source profile"
	}
	return append([]byte(nil), request.Body...), request.Headers, meta, nil
}

// liveCandidateCachePath is where the last winning decoder candidate is kept;
// LIVE_VM_CANDIDATE_CACHE overrides it, "off" disables the cache.
func liveCandidateCachePath() string {
	if p := os.Getenv("LIVE_VM_CANDIDATE_CACHE"); p != "" {
		if p == "off" {
			return ""
		}
		return p
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "kasada-vm", "candidate.txt")
}

func liveCandidateCacheLoad(path string) (string, bool) {
	if path == "" {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return "", false
	}
	return string(raw), true
}

func liveCandidateCacheStore(path, value string) {
	if path == "" {
		return
	}
	if os.MkdirAll(filepath.Dir(path), 0700) == nil {
		_ = os.WriteFile(path, []byte(value), 0600)
	}
}
