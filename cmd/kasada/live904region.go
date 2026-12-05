package main

// Region dump for the real 904 program. Each fingerprint field runs as a
// contiguous span of steps, so dumping every string operand a span reads
// recovers that field's property-name list and the reflection API it uses,
// straight out of the executing bytecode. No JavaScript is evaluated and no
// browser is driven: this reads the same pure-Go run the gate compares.
import (
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// live904RegionSpec is "from-to" sequence ranges from the LIVE904_REGIONS
// environment variable, so a span can be dumped without changing the gate.
func live904Regions(recorded []*vm.LiveKernelStep) map[string]any {
	spec := os.Getenv("LIVE904_REGIONS")
	if spec == "" {
		return nil
	}
	regions := []any{}
	for _, part := range strings.Split(spec, ",") {
		bounds := strings.SplitN(strings.TrimSpace(part), "-", 2)
		if len(bounds) != 2 {
			continue
		}
		from, errFrom := strconv.Atoi(bounds[0])
		to, errTo := strconv.Atoi(bounds[1])
		if errFrom != nil || errTo != nil {
			continue
		}
		if from < 0 {
			from = 0
		}
		if to > len(recorded) {
			to = len(recorded)
		}
		// Consecutive duplicates are the same key re-read by the next operand
		// slot; collapsing them leaves the chain readable.
		keys, last := []string{}, ""
		for index := from; index < to; index++ {
			for _, read := range recorded[index].Reads {
				if read.Value.Object != nil || read.Value.Symbol != nil ||
					read.Value.Primitive.Kind != vm.KindString {
					continue
				}
				text := read.Value.Primitive.Str
				if len(text) > 64 || text == last {
					continue
				}
				keys = append(keys, text)
				last = text
			}
		}
		regions = append(regions, map[string]any{
			"from": from, "to": to, "strings": len(keys), "read": keys,
		})
	}
	return map[string]any{"regions": regions,
		"limitation": "String operands read in the span, consecutive duplicates collapsed; " +
			"evidence of the keys the field touches, not a parsed expression."}
}
