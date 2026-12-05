package main

// Unsettled-promise attribution.
//
// §2.1 established the structural gate: the fingerprint collectors do not
// settle, their 800 ms races lose, and the 1500 ms master timeout tears the run
// down before a /tl body is assembled. Naming the promises that never settle is
// the prerequisite for fixing it.
//
// The realm's promise hook already carries per-promise identity, which I first
// mis-read as too coarse: it emits
//
//	new:<id>
//	then:pending:<id> | then:fulfilled:<id> | then:rejected:<id>
//	settle:<state>:reactions=<n>:<id>
//	run:<jobKind>, enqueue:thenable, run:thenable
//
// so a promise created with no later `settle:` for its id never settled. This
// reads a run's go-promises-904.json (written with LIVE904_PROMISES=1) and
// reports those, with the kernel step each was created at so it can be located
// in the step trace, and with the `then:pending` count for each — a promise
// with pending reactions is one something is WAITING on, which is what makes a
// race lose.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// livePromiseCreationWindow is how many recorded steps contribute string
// operands to a promise creation's path. Wider than the throw window, because
// a collector's `new Promise` sits after its whole setup rather than right on
// top of the read that names it.
const livePromiseCreationWindow = 400

// livePromiseFact is one promise's life as the log records it.
type livePromiseFact struct {
	ID            string `json:"id"`
	CreatedAtStep int    `json:"created_at_step"`
	Settled       bool   `json:"settled"`
	SettleState   string `json:"settle_state,omitempty"`
	SettledAtStep int    `json:"settled_at_step,omitempty"`
	PendingThens  int    `json:"pending_then_registrations"`
	ThenStates    int    `json:"settled_then_registrations"`
	Path          string `json:"creation_path,omitempty"`
}

// liveUnsettledPromises reports every promise created and never settled.
func liveUnsettledPromises(input, out string) error {
	if input == "" || out == "" {
		return fmt.Errorf("-input must be a run's go-promises-904.json and -out a directory")
	}
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var report struct {
		Events int             `json:"events"`
		Log    [][]json.Number `json:"-"`
		Raw    [][]any         `json:"log"`
	}
	if err = json.Unmarshal(source, &report); err != nil {
		return err
	}
	facts := map[string]*livePromiseFact{}
	order := []string{}
	counts := map[string]int{}
	for _, entry := range report.Raw {
		if len(entry) != 2 {
			continue
		}
		step := 0
		if number, ok := entry[0].(float64); ok {
			step = int(number)
		}
		event, ok := entry[1].(string)
		if !ok {
			continue
		}
		// Count the event shapes too, so an unexpected one is visible rather
		// than silently skipped.
		shape := event
		if cut := strings.LastIndex(event, ":0x"); cut >= 0 {
			shape = event[:cut]
		}
		counts[shape]++
		switch {
		case strings.HasPrefix(event, "new:"):
			id := event[len("new:"):]
			if _, seen := facts[id]; !seen {
				facts[id] = &livePromiseFact{ID: id, CreatedAtStep: step}
				order = append(order, id)
			}
		case strings.HasPrefix(event, "path:"):
			// path:<id>:<operands>
			rest := event[len("path:"):]
			cut := strings.Index(rest, ":")
			if cut < 0 {
				continue
			}
			if fact, seen := facts[rest[:cut]]; seen {
				fact.Path = rest[cut+1:]
			}
		case strings.HasPrefix(event, "settle:"):
			// settle:<state>:reactions=<n>:<id>
			parts := strings.Split(event, ":")
			if len(parts) < 4 {
				continue
			}
			id := parts[len(parts)-1]
			fact, seen := facts[id]
			if !seen {
				fact = &livePromiseFact{ID: id, CreatedAtStep: -1}
				facts[id] = fact
				order = append(order, id)
			}
			fact.Settled, fact.SettleState, fact.SettledAtStep = true, parts[1], step
		case strings.HasPrefix(event, "then:"):
			parts := strings.Split(event, ":")
			if len(parts) < 3 {
				continue
			}
			id := parts[len(parts)-1]
			fact, seen := facts[id]
			if !seen {
				fact = &livePromiseFact{ID: id, CreatedAtStep: -1}
				facts[id] = fact
				order = append(order, id)
			}
			if parts[1] == "pending" {
				fact.PendingThens++
			} else {
				fact.ThenStates++
			}
		}
	}
	unsettled := []*livePromiseFact{}
	settled := 0
	for _, id := range order {
		if facts[id].Settled {
			settled++
			continue
		}
		unsettled = append(unsettled, facts[id])
	}
	// Most-awaited first: a promise with pending `then` registrations is one
	// something is blocked on, which is what makes a race fall to its timeout.
	sort.Slice(unsettled, func(a, b int) bool {
		if unsettled[a].PendingThens != unsettled[b].PendingThens {
			return unsettled[a].PendingThens > unsettled[b].PendingThens
		}
		return unsettled[a].CreatedAtStep < unsettled[b].CreatedAtStep
	})
	fmt.Printf("promises: %d created, %d settled, %d NEVER SETTLED\n",
		len(order), settled, len(unsettled))
	shown := 0
	for _, fact := range unsettled {
		if fact.PendingThens == 0 && shown >= 12 {
			continue
		}
		path := fact.Path
		if len(path) > 150 {
			path = path[len(path)-150:]
		}
		fmt.Printf("  step %-7d pending=%-3d %s\n", fact.CreatedAtStep, fact.PendingThens, path)
		shown++
		if shown >= 30 {
			break
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "unsettled-promises.json"), map[string]any{
		"source": input, "events": len(report.Raw),
		"created": len(order), "settled": settled, "never_settled": len(unsettled),
		"event_shapes": counts, "unsettled": unsettled,
		"limitation": "A promise is 'never settled' when the log holds a new: event for its " +
			"id and no settle: event. Ids are pointer-derived, so an id can in principle be " +
			"reused after collection; the created-at step disambiguates. Promises the hook " +
			"never saw created (created_at_step -1) were observed only through then/settle.",
	})
}
