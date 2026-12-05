package main

// installLive904GlobalInventory declares the globals the 904 program sweeps,
// with the shapes observed in the ORIGINAL Node oracle. Existence, typeof,
// function name/length and toStringTag are reproduced; behaviour is not. Every
// stub records its own use, so the step comparison and the recorded host events
// together show exactly which of these the program does more than probe for.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type live904InventoryReport struct {
	Declared  int      `json:"declared"`
	Skipped   []string `json:"skipped_already_present"`
	NodeOnly  []string `json:"node_only_declared"`
	Functions int      `json:"functions"`
	Objects   int      `json:"objects"`
}

func installLive904GlobalInventory(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), includeNodeOnly bool) (*live904InventoryReport, error) {
	out := &live904InventoryReport{Skipped: []string{}, NodeOnly: []string{}}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	for _, entry := range live904GlobalEntries {
		if entry.NodeOnly && !includeNodeOnly {
			continue
		}
		// Never clobber a global an earlier fixture already declared.
		present, err := r.Global.Has(str(entry.Name))
		if err != nil {
			return nil, err
		}
		if present {
			out.Skipped = append(out.Skipped, entry.Name)
			continue
		}
		name := entry.Name
		switch entry.Kind {
		case "function":
			prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return nil, err
			}
			f, err := r.NativeFunction(entry.FuncName, float64(entry.Length), true,
				func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
					record("global."+name, args)
					// A declared-existence stub must not pretend to work: a real
					// call is a gap the step comparison should expose, not hide.
					return vm.LiveValue{}, r.Coercion.TypeError(
						"declared existence-only global " + name + " was invoked")
				})
			if err != nil {
				return nil, err
			}
			if _, err = f.DefineOwnProperty(str("prototype"),
				vm.LiveProperty{Value: vm.LiveValue{Object: prototype}, Writable: true}); err != nil {
				return nil, err
			}
			// Standard globals are writable, NON-enumerable and configurable. The
			// 904 program counts "for (var k in window)", so an enumerable
			// declaration changes a fingerprint signal.
			if _, err = r.Global.DefineOwnProperty(str(entry.Name),
				vm.LiveProperty{Value: vm.LiveValue{Object: f}, Writable: entry.Writable,
					Enumerable: entry.Enumerable, Configurable: entry.Config}); err != nil {
				return nil, err
			}
			out.Functions++
		case "object":
			o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return nil, err
			}
			if entry.Tag != "" {
				if _, err = o.DefineOwnProperty(vm.LiveToStringTagKey(),
					vm.LiveProperty{Value: str(entry.Tag), Configurable: true}); err != nil {
					return nil, err
				}
			}
			if _, err = r.Global.DefineOwnProperty(str(entry.Name),
				vm.LiveProperty{Value: vm.LiveValue{Object: o}, Writable: entry.Writable,
					Enumerable: entry.Enumerable, Configurable: entry.Config}); err != nil {
				return nil, err
			}
			out.Objects++
		default:
			return nil, fmt.Errorf("unsupported declared global kind %q for %s", entry.Kind, entry.Name)
		}
		out.Declared++
		if entry.NodeOnly {
			out.NodeOnly = append(out.NodeOnly, entry.Name)
		}
	}
	return out, nil
}
