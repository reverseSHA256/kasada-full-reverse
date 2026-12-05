package main

import (
	"net/http"
	"testing"
)

// The /tl state is what the rest of the chain runs on. It is issued through
// headers, independently of whether the response carries a body, so the two
// facts are reported separately rather than one standing in for the other.
func TestKasadaTLStateIssued(t *testing.T) {
	for _, c := range []struct {
		name   string
		ct, st string
		want   bool
	}{
		{name: "both issued", ct: "04abc", st: "1792595151744", want: true},
		{name: "no ct", st: "1792595151744"},
		{name: "no st", ct: "04abc"},
		{name: "st not numeric", ct: "04abc", st: "soon"},
		{name: "st NaN", ct: "04abc", st: "NaN"},
		{name: "st infinity", ct: "04abc", st: "+Inf"},
		{name: "st negative infinity", ct: "04abc", st: "-Inf"},
		{name: "neither"},
	} {
		t.Run(c.name, func(t *testing.T) {
			header := http.Header{}
			if c.ct != "" {
				header.Set("x-kpsdk-ct", c.ct)
			}
			if c.st != "" {
				header.Set("x-kpsdk-st", c.st)
			}
			if _, _, ok := kasadaTLState(header); ok != c.want {
				t.Fatalf("got %t, want %t", ok, c.want)
			}
		})
	}
}
