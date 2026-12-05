package vm

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestLiveDataOriginalVectors(t *testing.T) {
	for _, decoder := range []struct {
		tag        int
		name, file string
		run        func([]float64) []uint16
	}{
		{0, "type0", "testdata/livedata-type0-original.json", DecodeLiveDataType0},
		{1, "type1", "testdata/livedata-type1-original.json", DecodeLiveDataType1},
		{2, "type2", "testdata/livedata-type2-original.json", DecodeLiveDataType2},
	} {
		t.Run(decoder.name, func(t *testing.T) {
			b, err := os.ReadFile(decoder.file)
			if err != nil {
				t.Fatal(err)
			}
			var report struct {
				Source string `json:"source_sha256"`
				Cases  []struct {
					Name  string
					Input []float64
					Units []uint16
				}
			}
			if err := json.Unmarshal(b, &report); err != nil {
				t.Fatal(err)
			}
			if report.Source != "9fd92d127eed8bbef45722d431f6d50306b5300ba0c4fefd75cde4f9bae9e88f" || len(report.Cases) != 36 {
				t.Fatal("unexpected original data-decoder fixture")
			}
			for _, c := range report.Cases {
				t.Run(c.Name, func(t *testing.T) {
					if got := decoder.run(c.Input); !slices.Equal(got, c.Units) {
						t.Fatal("Go differs from original selected and dispatcher closure outputs")
					}
					got, err := DecodeLiveData(append([]float64{float64(decoder.tag)}, c.Input...))
					if err != nil || !slices.Equal(got, c.Units) {
						t.Fatalf("Go dispatcher differs from original: %v", err)
					}
				})
			}
		})
	}
}
