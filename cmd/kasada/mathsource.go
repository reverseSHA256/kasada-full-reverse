package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Public pinned reference sources are inert evidence. They are never compiled
// or executed by production; native numerics are translated and tested in Go.
func fetchMathSources(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	files := []map[string]any{}
	for _, item := range []struct{ name, path string }{{"ieee754.cc", "deps/v8/src/base/ieee754.cc"}, {"math.tq", "deps/v8/src/builtins/math.tq"}, {"V8-LICENSE", "deps/v8/LICENSE"}, {"native-pow.cc", "deps/v8/src/numbers/ieee754.cc"}, {"ieee754.h", "deps/v8/src/base/ieee754.h"}} {
		url := "https://raw.githubusercontent.com/nodejs/node/v24.21.0/" + item.path
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
		response.Body.Close()
		if err != nil {
			return err
		}
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("pinned source %s status %d", item.name, response.StatusCode)
		}
		if len(body) >= 4<<20 {
			return fmt.Errorf("pinned source too large")
		}
		if err = os.WriteFile(filepath.Join(out, item.name), body, 0600); err != nil {
			return err
		}
		files = append(files, map[string]any{"url": url, "sha256": digest(body), "bytes": len(body), "status": response.StatusCode, "file": item.name})
	}
	runs := []toolRun{execute(ctx, filepath.Join(out, "node-version.log"), "node", "--version"), execute(ctx, filepath.Join(out, "v8-version.log"), "node", "-p", "process.versions.v8"), execute(ctx, filepath.Join(out, "v8-options.log"), "node", "--v8-options")}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_tag": "nodejs/node v24.21.0", "files": files, "commands": runs, "scope": "Public pinned native Math source and license. Not ips.js custom bytecode or application evidence."})
}
