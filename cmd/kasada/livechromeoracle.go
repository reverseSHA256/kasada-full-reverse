package main

// -mode live-chrome-oracle -scenario <file.js> -out <dir>: measure real Chrome
// with no CDP. A local server serves a page running the scenario; the page
// calls report(value), which POSTs JSON back; the server saves it and exits.
// Launch real Chrome on the printed URL with a fresh --user-data-dir.

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func liveChromeOracle(scenario, out string) error {
	script, err := os.ReadFile(scenario)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:8898")
	if err != nil {
		return err
	}
	done := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>oracle</title></head><body><script>
function report(v){fetch("/result",{method:"POST",body:JSON.stringify(v)})}
(async function(){try{%s}catch(e){report({error:String(e),stack:e.stack})}})();
</script></body></html>`, script)
	})
	mux.HandleFunc("/frame", func(w http.ResponseWriter, r *http.Request) {
		frame, _ := os.ReadFile(os.Getenv("LIVE_ORACLE_FRAME"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head></head><body><script>
function report(v){fetch("/result",{method:"POST",body:JSON.stringify(v)})}
(async function(){try{%s}catch(e){report({error:String(e),stack:e.stack})}})();
</script></body></html>`, frame)
	})
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = os.WriteFile(filepath.Join(out, "result.json"), body, 0600)
		fmt.Println(string(body))
		close(done)
	})
	go http.Serve(ln, mux)
	fmt.Println("oracle on http://127.0.0.1:8898/")
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		return fmt.Errorf("no result within 60 s")
	}
	time.Sleep(300 * time.Millisecond)
	return nil
}
