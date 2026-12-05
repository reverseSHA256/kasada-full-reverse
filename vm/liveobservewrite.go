package vm

// Property-write observation.
//
// The 904 program fills a 19-key fingerprint envelope, and the step log cannot
// show what lands in it: every non-primitive operand is recorded as the literal
// string "object", so writes to the envelope keys all read back as "object".
// Three rounds of reasoning about which promises never settle failed to
// identify which fields end up degraded, so the direct question — what is
// actually IN each field — needs a direct answer.
//
// ObserveWrite is a nil-default research hook in the same shape as
// LiveNullishMetadataSites: zero cost when unset, records only, and changes no
// value the program can see.
import (
	"sort"
	"strconv"
	"strings"
)

// liveDescribeMaxLength bounds a description so a large buffer cannot be
// rendered in full by accident.
const liveDescribeMaxLength = 1024

// LiveDescribeValue renders a value for research output: primitives plainly,
// objects as their own enumerable properties to the given depth. Cycles are
// cut, the result is bounded, and nothing is coerced — a getter is reported as
// an accessor rather than being called, because calling it would run program
// code and change the run being observed.
func LiveDescribeValue(value LiveValue, depth int) string {
	return liveDescribe(value, depth, map[LiveObject]bool{})
}

func liveDescribe(value LiveValue, depth int, seen map[LiveObject]bool) string {
	if value.Symbol != nil {
		return "symbol"
	}
	if value.Object == nil {
		switch value.Primitive.Kind {
		case KindUndefined:
			return "undefined"
		case KindNull:
			return "null"
		case KindBoolean:
			if value.Primitive.Bool {
				return "true"
			}
			return "false"
		case KindNumber:
			return strconv.FormatFloat(value.Primitive.Num, 'g', -1, 64)
		case KindString:
			text := value.Primitive.Str
			if len(text) > 96 {
				return strconv.Quote(text[:96]) + "+" + strconv.Itoa(len(text)-96)
			}
			return strconv.Quote(text)
		}
		return "primitive"
	}
	if _, ok := value.Object.(LiveCallable); ok {
		return "function"
	}
	if seen[value.Object] {
		return "<cycle>"
	}
	if depth <= 0 {
		return "{...}"
	}
	seen[value.Object] = true
	defer delete(seen, value.Object)

	lister, ok := value.Object.(interface {
		OrdinaryOwnKeys() ([]LiveValue, error)
	})
	if !ok {
		return "{?}"
	}
	keys, err := lister.OrdinaryOwnKeys()
	if err != nil {
		return "{!}"
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		if key.Object != nil || key.Symbol != nil || key.Primitive.Kind != KindString {
			continue
		}
		names = append(names, key.Primitive.Str)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		owner, ok := value.Object.(interface {
			OwnProperty(LiveValue) (LiveProperty, bool, error)
		})
		if !ok {
			continue
		}
		property, exists, err := owner.OwnProperty(LivePrimitive(String(name)))
		if err != nil || !exists {
			continue
		}
		if property.Accessor {
			// Not invoked: calling a getter would run program code.
			parts = append(parts, name+":<accessor>")
			continue
		}
		parts = append(parts, name+":"+liveDescribe(property.Value, depth-1, seen))
		if len(strings.Join(parts, ",")) > liveDescribeMaxLength {
			parts = append(parts, "...")
			break
		}
	}
	rendered := "{" + strings.Join(parts, ",") + "}"
	if len(rendered) > liveDescribeMaxLength {
		rendered = rendered[:liveDescribeMaxLength] + "...}"
	}
	return rendered
}

// liveObserveWrite is the installed observer. The ordinary-object write path
// has no realm pointer, so the hook is package level; LiveCoreRealm.ObserveWrite
// is the field callers set, and SetObserveWrite keeps the two in step.
var liveObserveWrite func(target LiveObject, key string, value LiveValue)

// SetObserveWrite installs or clears the property-write observer.
func SetObserveWrite(observer func(target LiveObject, key string, value LiveValue)) {
	liveObserveWrite = observer
}
