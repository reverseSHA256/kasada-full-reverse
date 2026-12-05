package main

import (
	"strings"
	"testing"
)

func TestIPSLooksCut(t *testing.T) {
	full := `KPSDK.scriptStart=KPSDK.now();"use strict";(function(){var S=1;w(A)})();`
	for body, want := range map[string]bool{
		full:               false,
		full + "\n":        false,
		full[:len(full)/2]: true,
		"":                 false, // inline challenge: no ips.js at all
	} {
		if got := ipsLooksCut(body); got != want {
			t.Errorf("ipsLooksCut(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestVMFailureNamesACutIPS(t *testing.T) {
	err := vmFailure("served source declares no operand tag array", "KPSDK.scriptStart=KPSDK.now();(function(){var S")
	if !strings.Contains(err.Error(), "ips_incomplete") {
		t.Fatalf("cut ips.js not named: %v", err)
	}
	err = vmFailure("some other fault", `(function(){})();`)
	if strings.Contains(err.Error(), "ips_incomplete") || !strings.Contains(err.Error(), "some other fault") {
		t.Fatalf("full ips.js must keep the VM message: %v", err)
	}
}
