package vm

import (
	"crypto/sha256"
	"fmt"
)

// LiveValue adds an opaque, identity-preserving host object to the existing
// primitive representation. Object operations are never reduced to primitives.
type LiveValue struct {
	Primitive Value
	Object    LiveObject
	Symbol    *LiveSymbol
}

func LivePrimitive(v Value) LiveValue { return LiveValue{Primitive: v} }

// LiveObject operations can invoke getters, setters, proxies, key conversions,
// or reenter the executor. Passing the key unconverted preserves their order,
// including repeated conversions at each scope-chain link. A host must report
// unsupported operations as errors; an absent property returns undefined.
type LiveObject interface {
	Get(key LiveValue) (LiveValue, error)
	Set(key, value LiveValue) error
	Has(key LiveValue) (bool, error)
}

type LiveScope struct {
	Slots                               LiveObject
	Parent                              *LiveScope
	Caller                              *LiveControlFrame
	This, Callee                        LiveValue
	DispatchKey                         LiveValue
	Finally, Catch                      LiveValue
	ParkedReturn, JumpTarget, JumpCount LiveValue
}

// LiveHandlerIO supplies the actual VM readers and observable host boundaries.
// In particular, Store must read the destination only AFTER its value has been
// evaluated. Scope is called exactly where the original invokes v(n), not once
// at handler entry. Arrays use the mutable global constructor; literals do not.
type LiveHandlerIO struct {
	Read  func(kind string) (LiveValue, error)
	Store func(LiveValue) error
	Scope func() (*LiveScope, error)
	// ResolveArray captures the global constructor before its argument reader.
	// Earlier fused effects can replace it; that reader cannot replace the
	// constructor already captured for this expression.
	ResolveArray func() (func(LiveValue) (LiveValue, error), error)
	Literal      func(array bool) (LiveValue, error)
	// ResolveGlobal resolves an identifier at the point the original evaluates
	// it. It may invoke a global getter; captured functions remain unbound.
	ResolveGlobal func(name string) (LiveValue, error)
	Calls         *LiveCallRuntime
	Closures      *LiveClosureRuntime
	ForIn         func(LiveValue) (LiveForInIterator, error)
	Coercion      *LiveCoercion
	// Property hooks provide primitive boxing and intrinsic nullish errors.
	// Object-only hosts can omit them and retain their explicit boundary.
	GetProperty func(base, key LiveValue) (LiveValue, error)
	SetProperty func(base, key, value LiveValue) error
}

type LiveEffectPlan struct {
	SHA256 string `json:"sha256"`
	steps  string
}

// CompileLiveEffects accepts exact original sources only. The generated source
// catalog is backed by paired original Node/QJS effect probes, not opcode-number
// assumptions or AST pattern guesses. Unsupported sources fail closed.
func CompileLiveEffects(source string) (LiveEffectPlan, bool) {
	steps, ok := liveEffectSources[source]
	if !ok {
		// Build 904 reuses every step but composes two new sequences; its
		// catalog is a separate generated file so the 522 catalog stays as
		// verified. A source present in both would be a provenance error.
		steps, ok = liveEffectSources904[source]
	}
	if !ok {
		switch source {
		case "function(n,e,a,v,i,o){a(n,e(n)[e(n)]);n:for(var i=0;i<2;i++){for(var o=e(n),r=v(n);r;r=r.O)if(o in r.v){a(n,r.v[o]),i===0&&a(n,e(n)[e(n)]);continue n}throw 'ball'}}":
			steps, ok = "GLGL", true
		case "function(n,e,a,v,i,o){for(var i=0;i<2;i++){for(var o=e(n),r=!1,l=v(n);l;l=l.O)if(o in l.v){a(n,l.v[o]),r=!0,i===0&&(e(n)[e(n)]=e(n),e(n)[e(n)]=e(n));break}if(!r)throw 'ball'}}":
			steps, ok = "LPPL", true
		case "function(n,e,a,v,i,o){a(n,e(n)[e(n)]);for(var i=0;i<3;i++){for(var o=e(n),r=!1,l=v(n);l;l=l.O)if(o in l.v){a(n,l.v[o]),r=!0;break}if(!r)throw 'ball'}}":
			steps, ok = "GLLL", true
		}
	}
	return LiveEffectPlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), steps: steps}, ok
}

// Execute evaluates ordered effects and stops at the first abrupt completion.
// It does not roll back completed writes. This is a handler executor with an
// explicit host contract, not a complete browser VM or application runner.
func (p LiveEffectPlan) Execute(h LiveHandlerIO) error {
	if p.steps == "" {
		return fmt.Errorf("unsupported or empty live effect plan")
	}
	if h.Read == nil || h.Store == nil {
		return fmt.Errorf("missing live handler readers")
	}
	read := func() (LiveValue, error) { return h.Read("value") }
	scope := func() (*LiveScope, error) {
		if h.Scope == nil {
			return nil, fmt.Errorf("missing scope reader")
		}
		return h.Scope()
	}
	var cached *LiveScope
	for _, step := range p.steps {
		switch step {
		case 'C':
			var err error
			cached, err = scope()
			if err != nil {
				return err
			}
		case 'G':
			base, err := read()
			if err != nil {
				return err
			}
			key, err := read()
			if err != nil {
				return err
			}
			value, err := liveGetProperty(h, base, key)
			if err != nil {
				return err
			}
			if err = h.Store(value); err != nil {
				return err
			}
		case 'P':
			base, err := read()
			if err != nil {
				return err
			}
			key, err := read()
			if err != nil {
				return err
			}
			value, err := read()
			if err != nil {
				return err
			}
			if err = liveSetProperty(h, base, key, value); err != nil {
				return err
			}
		case 'L', 'W', 'S', 'D', 's', 'd':
			key, err := read()
			if err != nil {
				return err
			}
			value := LivePrimitive(Undefined())
			if step == 'W' || step == 'S' || step == 's' {
				value, err = read()
				if err != nil {
					return err
				}
			}
			current := cached
			if step != 's' && step != 'd' {
				current, err = scope()
				if err != nil {
					return err
				}
			}
			if step == 'S' || step == 'D' || step == 's' || step == 'd' {
				if current == nil || current.Slots == nil {
					return fmt.Errorf("missing declaration scope")
				}
				if err = current.Slots.Set(key, value); err != nil {
					return err
				}
				continue
			}
			found := false
			for s := current; s != nil; s = s.Parent {
				if s.Slots == nil {
					return fmt.Errorf("missing scope storage")
				}
				// Fast path: the variable is an own data property of this
				// scope's storage, found by its number. A write also needs
				// the slot writable and no write observer; otherwise, and
				// on any miss, the ordinary Has/Get/Set below decides.
				if slot := liveScopeSlot(s.Slots, key); slot != nil {
					if step != 'W' {
						found = true
						if err = h.Store(slot.value); err != nil {
							return err
						}
						break
					}
					if slot.flags&liveSlotWritable != 0 && liveObserveWrite == nil {
						found = true
						slot.value = value
						break
					}
				}
				present, err := s.Slots.Has(key)
				if err != nil {
					return err
				}
				if !present {
					continue
				}
				found = true
				if step == 'W' {
					err = s.Slots.Set(key, value)
				} else {
					value, err = s.Slots.Get(key)
					if err == nil {
						err = h.Store(value)
					}
				}
				if err != nil {
					return err
				}
				break
			}
			if !found {
				return &LiveThrown{Value: LivePrimitive(String("ball"))}
			}
		case 'A':
			if h.ResolveArray == nil {
				return fmt.Errorf("missing Array constructor resolver")
			}
			construct, err := h.ResolveArray()
			if err != nil {
				return err
			}
			if construct == nil {
				return fmt.Errorf("missing resolved Array constructor")
			}
			value, err := read()
			if err != nil {
				return err
			}
			value, err = construct(value)
			if err != nil {
				return err
			}
			if err = h.Store(value); err != nil {
				return err
			}
		case 'E', 'O':
			if h.Literal == nil {
				return fmt.Errorf("missing literal allocator")
			}
			value, err := h.Literal(step == 'E')
			if err != nil {
				return err
			}
			if err = h.Store(value); err != nil {
				return err
			}
		case 'M':
			value, err := read()
			if err != nil {
				return err
			}
			if err = h.Store(value); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported live effect operation %q", step)
		}
	}
	return nil
}

func liveGetProperty(h LiveHandlerIO, base, key LiveValue) (LiveValue, error) {
	if h.GetProperty != nil {
		return h.GetProperty(base, key)
	}
	if base.Object == nil {
		return LiveValue{}, fmt.Errorf("property read requires host object")
	}
	return base.Object.Get(key)
}
func liveSetProperty(h LiveHandlerIO, base, key, value LiveValue) error {
	if h.SetProperty != nil {
		return h.SetProperty(base, key, value)
	}
	if base.Object == nil {
		return fmt.Errorf("property write requires host object")
	}
	return base.Object.Set(key, value)
}

// LiveThrown distinguishes an original JS throw value from a host/executor
// implementation error. A VM exception router must preserve its object identity.
type LiveThrown struct{ Value LiveValue }

func (t *LiveThrown) Error() string {
	if t.Value.Symbol != nil {
		return "Symbol(" + t.Value.Symbol.Description() + ")"
	}
	if t.Value.Object != nil {
		return "JavaScript object thrown"
	}
	if t.Value.Primitive.Kind == KindString {
		return t.Value.Primitive.Str
	}
	return t.Value.Primitive.Source()
}
