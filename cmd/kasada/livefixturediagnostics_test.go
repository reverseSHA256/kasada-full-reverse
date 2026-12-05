package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestFixtureDiagnosticsDoNotLeakBetweenCandidates(t *testing.T) {
	liveDigestInputs = [][]byte{[]byte("previous candidate")}
	liveMediaUnmeasured = map[string]int{"previous candidate": 1}
	liveCanPlayTypeMisses = map[string]bool{"previous candidate": true}
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installLive904Fixtures(r); err != nil {
		t.Fatal(err)
	}
	if len(liveDigestInputs) != 0 {
		t.Error("digest ledger retained a prior candidate's entries")
	}
	if len(liveMediaUnmeasured) != 0 {
		t.Error("media query misses retained a prior candidate's entries")
	}
	if len(liveCanPlayTypeMisses) != 0 {
		t.Error("codec misses retained a prior candidate's entries")
	}
}
