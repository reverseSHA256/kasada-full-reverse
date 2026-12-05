package main

import "testing"

// The 904 program builds TWO Web Workers from Blobs of its own text, and the
// two differ in when they answer, which is why one reply table is not enough.
//
// Worker 1 (53 chars) answers a posted message:
//
//	onmessage=function(){postMessage(navigator.language)}
//
// Worker 2 (316 chars) is an immediately-invoked async IIFE that answers on
// CONSTRUCTION, without ever being messaged — an OPFS sync-access-handle flush
// timing probe that posts a boolean:
//
//	(async()=>{try{const d=await navigator.storage.getDirectory(),
//	 f=await(await d.getFileHandle('_',{create:1})).createSyncAccessHandle(),
//	 b=new Uint8Array(1);let m=1/0,s,i=0;
//	 for(;i<3;i++){f.write(b);s=performance.now();f.flush();m=Math.min(m,performance.now()-s)}
//	 f.close();postMessage(m<.1)}catch{postMessage(false)}})()
//
// The fixture used to set onmessage = null and only record postMessage, so
// neither reply ever arrived. Each awaiting field stayed pending, the
// Promise.all they belong to never settled, and the 500 ms Promise.race timeout
// won — which is why NEITHER host reached the /tl send.

func TestLiveWorkerAnswerForTheLanguageProbe(t *testing.T) {
	a, ok := liveWorkerAnswerFor(liveWorkerSourceLanguage)
	if !ok {
		t.Fatal("the captured language worker source was not recognised")
	}
	if a.Kind != "string" {
		t.Fatalf("language probe answers kind %q, want string", a.Kind)
	}
	want, _ := bootstrapBrowserFixture["navigator"]["language"].(string)
	if want == "" {
		t.Fatal("fixture navigator.language is empty")
	}
	if a.StringValue != want {
		t.Fatalf("reply %q, want navigator.language %q", a.StringValue, want)
	}
	// It answers a message, so it must not fire on construction.
	if a.OnConstruct {
		t.Fatal("the language probe replies to a posted message, not on construction")
	}
}

func TestLiveWorkerAnswerForTheOPFSFlushProbe(t *testing.T) {
	a, ok := liveWorkerAnswerFor(liveWorkerSourceOPFSFlush)
	if !ok {
		t.Fatal("the captured OPFS flush worker source was not recognised")
	}
	if a.Kind != "boolean" {
		t.Fatalf("OPFS probe answers kind %q, want boolean", a.Kind)
	}
	// Measured in the same headless Chrome whose /tl the server accepted.
	if !a.BoolValue {
		t.Fatal("OPFS flush probe was measured as true in Chrome")
	}
	// It is an immediately-invoked IIFE: it posts without being messaged.
	if !a.OnConstruct {
		t.Fatal("the OPFS probe posts on construction, not in reply to a message")
	}
}

func TestLiveWorkerAnswerRefusesAnUnknownSource(t *testing.T) {
	// An unrecognised source must come back unanswered so it stays visible as
	// an open item; inventing a reply would fabricate a fingerprint field.
	for _, source := range []string{
		"", "self.close()", "onmessage=function(){postMessage(1)}",
		"onmessage=function(){postMessage(navigator.languages)}",
		"postMessage(navigator.hardwareConcurrency)",
	} {
		if a, ok := liveWorkerAnswerFor(source); ok {
			t.Fatalf("source %q was answered with %+v; unknown sources must be refused", source, a)
		}
	}
}
