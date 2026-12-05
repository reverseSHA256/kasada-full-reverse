package main

// Web Worker replies.
//
// The 904 program builds TWO Web Workers from Blobs of its own source text.
// Both sources were recovered from the running program — the Blob text is
// retained and reported as unrecognised_worker_sources until answered — and the
// two differ in WHEN they answer, which is why one reply shape is not enough:
//
//  1. 53 chars, answers a posted message:
//     onmessage=function(){postMessage(navigator.language)}
//     (also visible contiguously in the decoded string table,
//     evidence/2026-10-20/oracle917/oracle-904-regen.json, offset 4731)
//
//  2. 316 chars, an immediately-invoked async IIFE that answers on
//     CONSTRUCTION without ever being messaged — an OPFS sync-access-handle
//     flush-timing probe, which posts a boolean. It is assembled at run time
//     from several table fragments, so it is not contiguous in the table and
//     had to be read off the running program.
//
// The fixture previously set onmessage = null and only recorded postMessage, so
// neither reply ever arrived. Each field awaiting one stayed pending, the
// Promise.all they belong to never settled, and the 500 ms Promise.race timeout
// won — which is why NEITHER host reached the /tl send.
//
// One table answers a captured source for both hosts, so the Go fixture and the
// rendered JS fixture cannot drift. An unrecognised source is deliberately NOT
// answered: inventing a reply would fabricate a fingerprint field, and the run
// reports it in full so it stays an open item.
import (
	"strconv"
	"strings"
)

// liveWorkerSourceLanguage is the captured navigator.language probe.
const liveWorkerSourceLanguage = "onmessage=function(){postMessage(navigator.language)}"

// liveWorkerSourceOPFSFlush is the captured OPFS flush-timing probe, verbatim.
const liveWorkerSourceOPFSFlush = "(async()=>{try{const d=await navigator.storage.getDirectory()," +
	"f=await(await d.getFileHandle('_',{create:1})).createSyncAccessHandle()," +
	"b=new Uint8Array(1);let m=1/0,s,i=0;" +
	"for(;i<3;i++){f.write(b);s=performance.now();f.flush();m=Math.min(m,performance.now()-s)}" +
	"f.close();postMessage(m<.1)}catch{postMessage(false)}})()"

// liveWorkerOPFSFlushFast is what the OPFS probe posts.
//
// MEASURED, not chosen: the exact script was run in a real Worker in the same
// headless Chrome whose /tl the live host accepted (no x-kpsdk-r, and
// x-kpsdk-cr: true on the response), and it posted boolean true — each of the
// three flushes took under 0.1 ms. Recorded as a plausibility risk: true is
// this machine's answer, and a slower disk would post false, so this is a
// constant to re-measure rather than trust if a session is re-interrogated.
const liveWorkerOPFSFlushFast = true

// liveWorkerAnswer is what a captured worker source posts back.
type liveWorkerAnswer struct {
	// Kind is "string" or "boolean", matching what the source posts.
	Kind        string
	StringValue string
	BoolValue   bool
	// OnConstruct is true when the worker posts without being messaged first,
	// which is what an immediately-invoked IIFE does.
	OnConstruct bool
}

// liveWorkerAnswerFor matches a captured worker source and reports its reply.
// Matching is on the distinctive posting expression rather than the whole text,
// so a build-specific wrapper does not matter, but narrowly enough that a
// different probe (navigator.languages, say) does not match.
func liveWorkerAnswerFor(source string) (liveWorkerAnswer, bool) {
	switch {
	case strings.Contains(source, "postMessage(navigator.language)"):
		language, ok := bootstrapBrowserFixture["navigator"]["language"].(string)
		if !ok || language == "" {
			return liveWorkerAnswer{}, false
		}
		return liveWorkerAnswer{Kind: "string", StringValue: language}, true
	case strings.Contains(source, "createSyncAccessHandle") &&
		strings.Contains(source, "postMessage(m<.1)"):
		return liveWorkerAnswer{Kind: "boolean", BoolValue: liveWorkerOPFSFlushFast,
			OnConstruct: true}, true
	}
	return liveWorkerAnswer{}, false
}

// liveLastBlobText holds the text of the most recently constructed Blob, so
// URL.createObjectURL -> new Worker(url) can recover the worker's source. The
// program constructs the Blob, takes its object URL and passes that URL to
// Worker in one uninterrupted sequence, and the run is single-threaded, so the
// most recent Blob is the Worker's source. worker.source is recorded on every
// construction, so a sequence that broke this would be visible rather than
// silently answering the wrong script.
var liveLastBlobText string

// liveUnrecognisedWorkerSources accumulates, in full, every worker source the
// reply table does not answer. An unanswered worker is an unsettled promise, so
// the exact script has to be readable; the host-event wire format truncates long
// strings, which is why these are kept separately.
var liveUnrecognisedWorkerSources []string

// liveWorkerAnswerJS renders the reply table as a JS literal for the oracle
// fixture, so the rendered JS and the Go fixture answer from the same source of
// truth. Each entry is {m:<match>, m2:<second match or "">, k:<kind>,
// v:<value>, c:<on construct>}.
func liveWorkerAnswerJS() string {
	entries := []struct {
		match, match2, source string
	}{
		{"postMessage(navigator.language)", "", liveWorkerSourceLanguage},
		{"createSyncAccessHandle", "postMessage(m<.1)", liveWorkerSourceOPFSFlush},
	}
	var b strings.Builder
	b.WriteString("[")
	for i, e := range entries {
		answer, ok := liveWorkerAnswerFor(e.source)
		if !ok {
			continue
		}
		if i > 0 {
			b.WriteString(",")
		}
		value := "false"
		if answer.Kind == "string" {
			value = strconv.Quote(answer.StringValue)
		} else if answer.BoolValue {
			value = "true"
		}
		b.WriteString("{m:" + strconv.Quote(e.match) + ",m2:" + strconv.Quote(e.match2) +
			",k:" + strconv.Quote(answer.Kind) + ",v:" + value + ",c:" + boolJS(answer.OnConstruct) + "}")
	}
	b.WriteString("]")
	return b.String()
}

func boolJS(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
