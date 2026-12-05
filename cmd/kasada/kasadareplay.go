package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveSavedXHRResponse struct {
	URL     string
	Status  int
	Headers http.Header
	Body    []byte
}

var liveOfflineXHRResponse *liveSavedXHRResponse

func liveSavedXHRMatches(saved, request, document string) bool {
	base, err := url.Parse(document)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return false
	}
	ref, err := url.Parse(request)
	if err != nil {
		return false
	}
	return base.ResolveReference(ref).String() == saved
}

// kasadaVMReplay runs the VM-payload step against ALREADY-CAPTURED live inputs,
// with no network. It exists to answer one question conclusively offline: with
// the new decoder profile in place, does the build that was served live build
// and post a /tl body when paired with ITS OWN fp document and ips.js — rather
// than with a stale fixture bootstrap, which was the input mismatch that made
// the §11.26 run inconclusive.
//
// It reads the four artifacts a live solve saves (fp.body, ips.js,
// cloudflare-trace.body, and the serve time) from a captured solve directory
// and calls the same kasadaVMPayload the live chain calls at
// kasadasolve.go:376, so the only difference from a live run is that the bytes
// come from disk instead of the wire.
//
// -input is the captured solve directory; -at is the serve time; -reference is
// the page origin (the SSO url). The fingerprint session is static (row-diff
// reference) unless LIVE_FP_SEED names a solve's seed to replay.
func kasadaVMReplay(dir, pageURL, atStr, out string) error {
	if os.Getenv("LIVE_FP_SEED") != "" || os.Getenv("LIVE_FP_DEVICE") != "" {
		seed, fresh, err := liveSessionChoice()
		if err != nil {
			return err
		}
		if err = liveInstallSessionFromSpec(kasadaVMChildSpec{FPSeed: seed, FPFresh: fresh}, out); err != nil {
			return err
		}
	}
	if os.Getenv("LIVE_VM_REPLAY_XHR_RESPONSE") == "1" {
		var acquisition struct {
			Steps []struct {
				Name, Method, URL string
				Status            int
			}
		}
		raw, err := os.ReadFile(filepath.Join(dir, "solve.json"))
		if err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &acquisition); err != nil {
			return err
		}
		response := &liveSavedXHRResponse{}
		for _, step := range acquisition.Steps {
			if step.Name == "tl" && step.Method == "POST" {
				if response.URL != "" {
					return fmt.Errorf("ambiguous captured TL response")
				}
				response.URL, response.Status = step.URL, step.Status
			}
		}
		if response.URL == "" || response.Status < 200 || response.Status > 599 {
			return fmt.Errorf("offline XHR replay requires a saved completed TL HTTP response")
		}
		raw, err = os.ReadFile(filepath.Join(dir, "tl-headers.json"))
		if err != nil {
			return err
		}
		if err = json.Unmarshal(raw, &response.Headers); err != nil {
			return err
		}
		response.Body, err = os.ReadFile(filepath.Join(dir, "tl.body"))
		if err != nil {
			return err
		}
		previous := liveOfflineXHRResponse
		liveOfflineXHRResponse = response
		defer func() { liveOfflineXHRResponse = previous }()
	}
	templatePath, err := liveTLTemplateOptions()
	if err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339Nano, atStr)
	if err != nil {
		return fmt.Errorf("serve time -at must be RFC3339: %w", err)
	}
	fpBody, err := os.ReadFile(filepath.Join(dir, "fp.body"))
	if err != nil {
		return err
	}
	traceBody, err := os.ReadFile(filepath.Join(dir, "cloudflare-trace.body"))
	if err != nil {
		return err
	}
	sourcePath := filepath.Join(dir, "ips.js")
	if _, err = os.Stat(sourcePath); err != nil {
		return err
	}
	fp, err := vm.ParseFPDocument(string(fpBody))
	if err != nil {
		return fmt.Errorf("parse captured fp document: %w", err)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	// A live VM's location is the full /fp document URL, not the parent site
	// root. Reusing only -reference made an otherwise same-source comparison
	// change document.URL, baseURI and location inputs along with the code.
	pageURL, urlSource, err := kasadaReplayDocumentURL(dir, pageURL)
	if err != nil {
		return err
	}
	baseURL, err := url.Parse(pageURL)
	if err != nil {
		return err
	}
	// Live acquisition carries the requested build into FPDocument before the
	// VM payload step (kasadasolve.go). Offline replay reconstructs the same
	// value from the captured /fp URL when the response body does not repeat it.
	if fp.Version == "" {
		fp.Version = baseURL.Query().Get("x-kpsdk-v")
	}
	// The browser loads the src as written, query included; V8 stacks show it.
	path, err := url.Parse(fp.IPSSrc)
	if err != nil {
		return err
	}
	scriptURL := baseURL.ResolveReference(path).String()
	liveParentURL = liveParentURLFromAcquisition(dir)
	livePageGlobals = fp.PageGlobals
	body, tlHeaders, meta, payloadErr := kasadaVMPayload(sourcePath, pageURL, scriptURL,
		string(fpBody), string(traceBody), out, at, fp)
	if payloadErr == nil && templatePath != "" {
		var templateMeta map[string]any
		body, templateMeta, payloadErr = liveTLApplyTemplate(body, templatePath, out)
		meta["template"] = templateMeta
	}
	report := map[string]any{
		"captured_dir": dir, "serve_time": atStr, "vm_meta": meta,
		"document_url": pageURL, "document_url_source": urlSource,
		"fp_mc_fields": len(fp.MCFields), "fp_ips_path": fp.IPSPath,
		"fp_version": fp.Version,
	}
	if payloadErr != nil {
		report["error"] = payloadErr.Error()
		fmt.Printf("kasada vm replay: ERROR %v\n", payloadErr)
	} else {
		report["tl_body_bytes"] = len(body)
		report["tl_headers"] = tlHeaders
		_ = os.WriteFile(filepath.Join(out, "tl-body.bin"), body, 0600)
		fmt.Printf("kasada vm replay: generated an offline /tl body of %d bytes (build %v, key %v)\n",
			len(body), meta["build"], meta["handler_key"])
	}
	if err := writeJSON(filepath.Join(out, "kasada-vm-replay.json"), report); err != nil {
		return err
	}
	return payloadErr
}

func kasadaReplayDocumentURL(dir, reference string) (string, string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "solve.json"))
	if os.IsNotExist(err) {
		return reference, "reference argument (no acquisition report)", nil
	}
	if err != nil {
		return "", "", err
	}
	var acquisition struct {
		Steps []struct{ Name, Method, URL string }
	}
	if err = json.Unmarshal(raw, &acquisition); err != nil {
		return "", "", err
	}
	parent, err := url.Parse(reference)
	if err != nil {
		return "", "", err
	}
	for _, step := range acquisition.Steps {
		if step.Name != "fp" || step.Method != "GET" {
			continue
		}
		page, err := url.Parse(step.URL)
		if err != nil {
			return "", "", err
		}
		if page.Scheme != parent.Scheme || page.Host != parent.Host || page.Path == "" {
			return "", "", fmt.Errorf("captured FP document URL does not match reference origin")
		}
		return page.String(), "captured fp GET", nil
	}
	return "", "", fmt.Errorf("acquisition report contains no fp GET document URL")
}
