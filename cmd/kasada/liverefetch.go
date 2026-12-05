package main

// The live build rotates. On 2026-10-20 the host moved from j-1.2.904 to
// j-1.2.917 inside a single session, which makes any acceptance attempt built
// on 904 constants a test against a build the server no longer serves.
//
// This mode refetches the chain's first two hops with a bare Go client — no
// browser, no VM, no JavaScript evaluated — recovers the current ips.js, and
// reports which of the 904 decoder profile markers still hold. It answers one
// question: did the decoder change, or only the version stamp?
import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// live904ProfileMarkers are the exact source substrings ExtractLive904Script
// requires. Reporting them one by one localises a build change instead of
// collapsing it into a single "unsupported profile" error.
var live904ProfileMarkers = map[string]string{
	"operand_tags":     "var g=[38,40,20,44,6,22]",
	"bucket_checksum":  "f=3307601149",
	"bucket_multiple":  "i=[Math.round(+new Date/18000081)*a]",
	"checksum_window":  "s.length===19",
	"prefix_sum_proxy": "new Proxy",
}

// liveRefetchIPS fetches /fp for the requested version, follows the ips.js URL
// the document carries, and tests the recovered source against the 904 profile.
func liveRefetchIPS(base, version, out string) error {
	if base == "" {
		return fmt.Errorf("-input must be the chain base, e.g. https://k.twitchcdn.net/<a>/<b>")
	}
	if version == "" {
		return fmt.Errorf("-scenario must be the build version, e.g. j-1.2.917")
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second, Transport: liveChromeTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// One UA for the whole toolchain; see liveuseragent.go.
	const ua = liveChromeUA
	get := func(u string, hdr map[string]string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept-Language", liveChromeAcceptLanguage)
		req.Header.Set("sec-ch-ua", liveChromeClientHints()["sec-ch-ua"])
		req.Header.Set("sec-ch-ua-mobile", "?0")
		req.Header.Set("sec-ch-ua-platform", `"macOS"`)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return resp, body, err
	}
	report := map[string]any{"base": base, "requested_version": version}
	// A third-party solver's description claims a /mfc handshake yields
	// x-kpsdk-h. Earlier measurement said h is computed client-side, because it
	// appears in no captured response and a fresh isolated context issues no
	// /mfc at all. Those are different claims about the same header, so /mfc is
	// probed directly here: "01" is the documented "no h yet" sentinel.
	if mfcResp, _, mfcErr := get(base+"/mfc", map[string]string{
		"x-kpsdk-v": version, "x-kpsdk-h": "01", "Accept": "*/*",
		"Origin": "https://www.twitch.tv", "Referer": "https://www.twitch.tv/",
	}); mfcErr != nil {
		report["mfc_error"] = mfcErr.Error()
	} else {
		h := mfcResp.Header.Get("x-kpsdk-h")
		fc := mfcResp.Header.Get("x-kpsdk-fc")
		names := []string{}
		for name := range mfcResp.Header {
			names = append(names, strings.ToLower(name))
		}
		sort.Strings(names)
		report["mfc"] = map[string]any{
			"status": mfcResp.StatusCode, "response_header_names": names,
			"x_kpsdk_h_present": h != "", "x_kpsdk_h_len": len(h),
			"x_kpsdk_fc_present": fc != "", "x_kpsdk_fc_len": len(fc),
			"x_kpsdk_ct_present": mfcResp.Header.Get("x-kpsdk-ct") != "",
			"x_kpsdk_r":          mfcResp.Header.Get("x-kpsdk-r"),
		}
		fmt.Printf("/mfc: status=%d h_present=%t h_len=%d fc_present=%t\n",
			mfcResp.StatusCode, h != "", len(h), fc != "")
	}
	fpResp, fpBody, err := get(base+"/fp?x-kpsdk-v="+version, map[string]string{
		"Accept":         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Referer":        "https://www.twitch.tv/",
		"Sec-Fetch-Dest": "iframe", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site",
	})
	if err != nil {
		return err
	}
	report["fp_status"] = fpResp.StatusCode
	report["fp_len"] = len(fpBody)
	report["fp_ct_len"] = len(fpResp.Header.Get("x-kpsdk-ct"))
	report["fp_set_cookie_names"] = cookieNames(fpResp.Header.Values("Set-Cookie"))
	if err = os.WriteFile(filepath.Join(out, "fp.html"), fpBody, 0600); err != nil {
		return err
	}
	fp, err := vm.ParseFPDocument(string(fpBody))
	if err != nil {
		report["fp_parse_error"] = err.Error()
		return writeJSON(filepath.Join(out, "refetch.json"), report)
	}
	report["fp_document_version"] = fp.Version
	report["fp_version_matches_request"] = fp.Version == version
	report["fp_uid_len"] = len(fp.UID)
	report["fp_im_len"] = len(fp.IM)
	report["fp_mc_fields"] = len(fp.MCFields)
	ipsURL := "https://" + hostOf(base) + fp.IPSPath +
		"?KP_UIDz=" + fp.UID + "&x-kpsdk-v=" + fp.Version + "&x-kpsdk-im=" + fp.IM
	report["ips_path"] = fp.IPSPath
	ipsResp, ipsBody, err := get(ipsURL, map[string]string{
		"Accept": "*/*", "Referer": base + "/fp?x-kpsdk-v=" + fp.Version,
		"Sec-Fetch-Dest": "script", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-origin",
	})
	if err != nil {
		return err
	}
	report["ips_status"] = ipsResp.StatusCode
	report["ips_len"] = len(ipsBody)
	report["ips_sha256"] = digest(ipsBody)
	name := "ips-" + strings.ReplaceAll(fp.Version, ".", "_") + ".js"
	if err = os.WriteFile(filepath.Join(out, name), ipsBody, 0600); err != nil {
		return err
	}
	report["ips_saved"] = name
	// Which 904 markers survive tells whether the decoder itself moved.
	source := string(ipsBody)
	markers, missing := map[string]bool{}, []string{}
	for label, text := range live904ProfileMarkers {
		markers[label] = strings.Contains(source, text)
		if !markers[label] {
			missing = append(missing, label)
		}
	}
	report["profile_markers"] = markers
	report["profile_markers_missing"] = missing
	if extraction, extractErr := vm.ExtractLive904Script(source, time.Now(), 652); extractErr != nil {
		report["extract_904_error"] = extractErr.Error()
	} else {
		report["extract_904"] = map[string]any{
			"program_words": len(extraction.Program.Ints), "handlers": len(extraction.Handlers),
			"handler_key": extraction.HandlerKey, "string_offset": extraction.StringOffset,
			"original_words": extraction.OriginalWords, "bucket": extraction.Bucket,
		}
	}
	report["limitation"] = "Two GETs with a bare Go client. No JavaScript evaluated and no browser " +
		"driven. Marker presence shows whether the 904 decoder profile still applies; it does not " +
		"prove the program is unchanged."
	fmt.Printf("refetch: fp=%d ips=%d bytes version=%q markers_missing=%v\n",
		fpResp.StatusCode, len(ipsBody), fp.Version, missing)
	return writeJSON(filepath.Join(out, "refetch.json"), report)
}

// hostOf returns the host of an https base URL without parsing a full URL,
// because the base is supplied as "https://host/<a>/<b>".
func hostOf(base string) string {
	rest := strings.TrimPrefix(base, "https://")
	if i := strings.Index(rest, "/"); i >= 0 {
		return rest[:i]
	}
	return rest
}

func cookieNames(set []string) []string {
	names := []string{}
	for _, c := range set {
		if i := strings.IndexByte(c, '='); i > 0 {
			names = append(names, c[:i])
		}
	}
	return names
}
