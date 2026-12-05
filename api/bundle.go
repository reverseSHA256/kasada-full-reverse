//go:build bundle

package main

// One-file build (build-exe.sh): the VM child rides inside solve-api and is
// unpacked once into the user cache dir on start. KASADA_BIN overrides it.
// No site rides along (user 2026-12-04: "no site will be default"): every
// call names its site (fpUrl, pageUrl). CT_CONFIG may still fix one.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

//go:embed bundle/kasada.bin
var bundledChild []byte

func init() {
	sum := sha256.Sum256(bundledChild)
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "solve-api", hex.EncodeToString(sum[:6]))
	if err = os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("bundle: %v", err)
	}
	child := filepath.Join(dir, "kasada")
	if runtime.GOOS == "windows" {
		child += ".exe"
	}
	if st, err := os.Stat(child); err != nil || st.Size() != int64(len(bundledChild)) {
		tmp := child + ".tmp"
		if err := os.WriteFile(tmp, bundledChild, 0o755); err != nil {
			log.Fatalf("bundle: %v", err)
		}
		if err := os.Rename(tmp, child); err != nil {
			log.Fatalf("bundle: %v", err)
		}
	}
	if os.Getenv("KASADA_BIN") == "" {
		_ = os.Setenv("KASADA_BIN", child)
	}
}

// slimOnly (user 2026-11-18: "exe should only provide ua, all 4 main headers,
// reload true or false"): /ct answers like /token; /solve and /cd are off.
// /devices, /Solver/solve and /Solver/cd stay on (2026-11-22).
const slimOnly = true

// defaultSiteConfig: the exe has no site of its own.
const defaultSiteConfig = ""
