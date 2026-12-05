package vm

import (
	"crypto/sha256"
	"fmt"
)

// LiveForInIterator owns the realm's for-in semantics, including prototype
// traversal, shadowing, deletion and Proxy trap scheduling. Original Node,
// goja and QJS disagree on Proxy schedules; these must not be conflated.
// Next returns only string keys, with done true at completion.
type LiveForInIterator interface {
	Next() (key LiveValue, done bool, err error)
}

// LiveOrdinaryEnumerable is an explicit ordinary-object contract. Proxies and
// exotic objects must use their runtime-specific ForIn implementation instead.
// Own keys are snapshotted in JS own-key order; descriptors stay live so deletes
// between iterations are visible. A missing descriptor must return exists=false.
type LiveOrdinaryEnumerable interface {
	LiveObject
	OrdinaryOwnKeys() ([]LiveValue, error)
	OrdinaryOwnEnumerable(key LiveValue) (exists, enumerable bool, err error)
	GetPrototypeOf() (LiveValue, error)
}

type liveOrdinaryForIn struct {
	current           LiveValue
	keys              []LiveValue
	index             int
	initialized, done bool
	visited           map[string]bool
	objects           []LiveValue
}

// LiveOrdinaryForIn implements the ordinary prototype/descriptor traversal.
// Primitive boxing is realm-dependent (String/Number prototypes may change)
// and must be supplied by the host before calling this helper. Nullish values
// enumerate no keys, as observed in the original handler.
func LiveOrdinaryForIn(value LiveValue) (LiveForInIterator, error) {
	if !liveNullish(value) {
		if _, ok := value.Object.(LiveOrdinaryEnumerable); !ok {
			return nil, fmt.Errorf("for-in requires ordinary enumerable object or realm boxing")
		}
	}
	return &liveOrdinaryForIn{current: value, visited: map[string]bool{}}, nil
}

func (it *liveOrdinaryForIn) Next() (LiveValue, bool, error) {
	for !it.done {
		if liveNullish(it.current) {
			it.done = true
			break
		}
		object, ok := it.current.Object.(LiveOrdinaryEnumerable)
		if !ok {
			return LiveValue{}, false, fmt.Errorf("prototype is not an ordinary enumerable host")
		}
		if !it.initialized {
			for _, earlier := range it.objects {
				same, err := liveStrictEqual(earlier, it.current)
				if err != nil {
					return LiveValue{}, false, err
				}
				if same {
					return LiveValue{}, false, fmt.Errorf("ordinary prototype cycle in host")
				}
			}
			keys, err := object.OrdinaryOwnKeys()
			if err != nil {
				return LiveValue{}, false, err
			}
			it.objects = append(it.objects, it.current)
			it.keys = append([]LiveValue(nil), keys...)
			it.index = 0
			it.initialized = true
		}
		for it.index < len(it.keys) {
			key := it.keys[it.index]
			it.index++
			if key.Symbol != nil {
				continue
			}
			if key.Object != nil || key.Primitive.Kind != KindString {
				return LiveValue{}, false, fmt.Errorf("ordinary own keys contain a non-property key")
			}
			name := key.Primitive.Str
			if it.visited[name] {
				continue
			}
			exists, enumerable, err := object.OrdinaryOwnEnumerable(key)
			if err != nil {
				return LiveValue{}, false, err
			}
			if !exists {
				continue
			}
			it.visited[name] = true
			if enumerable {
				return key, false, nil
			}
		}
		prototype, err := object.GetPrototypeOf()
		if err != nil {
			return LiveValue{}, false, err
		}
		if prototype.Object == nil && (prototype.Symbol != nil || prototype.Primitive.Kind != KindNull) {
			return LiveValue{}, false, fmt.Errorf("ordinary prototype must be object or null")
		}
		it.current = prototype
		it.initialized = false
	}
	return LiveValue{}, true, nil
}

type LiveEnumerationPlan struct {
	SHA256 string `json:"sha256"`
	valid  bool
}

func CompileLiveEnumeration(source string) (LiveEnumerationPlan, bool) {
	p := LiveEnumerationPlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source)))}
	p.valid = source == "function(n,e,a,v,i,o){var v=e(n),i=[];for(var o in v)i.push(o);a(n,i)}"
	return p, p.valid
}

func (p LiveEnumerationPlan) Execute(h LiveHandlerIO) error {
	if !p.valid || h.Read == nil || h.Store == nil || h.Literal == nil || h.ForIn == nil {
		return fmt.Errorf("missing enumeration plan, readers or realm iterator")
	}
	value, err := h.Read("value")
	if err != nil {
		return err
	}
	array, err := h.Literal(true)
	if err != nil {
		return err
	}
	iterator, err := h.ForIn(value)
	if err != nil {
		return err
	}
	if iterator == nil {
		return fmt.Errorf("enumeration host returned a nil iterator")
	}
	for {
		key, done, err := iterator.Next()
		if err != nil {
			return err
		}
		if done {
			break
		}
		if key.Object != nil || key.Symbol != nil || key.Primitive.Kind != KindString {
			return fmt.Errorf("for-in host returned a non-string key")
		}
		push, err := liveField(array, "push")
		if err != nil {
			return err
		}
		if _, err = liveInvoke(push, array, []LiveValue{key}); err != nil {
			return err
		}
	}
	return h.Store(array)
}
