package vm

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// LiveFunctionFactory creates an ordinary function in the host realm. The host
// owns its function properties, prototype, construct behavior, and non-strict
// receiver normalization. body receives the normalized receiver and fresh
// invocation arguments. No JavaScript runtime is called by these plans.
type LiveFunctionFactory func(name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error)

// LiveClosureRuntime supplies realm functions and the actual VM runner.
// ScopeValue must preserve scope identity. Frames below model the ordinary
// arrays created by original h(); replaced frame objects, argument setters and
// Proxy scopes require further integration, as in the other control plans.
type LiveClosureRuntime struct {
	MetadataKey LiveValue
	NewFunction LiveFunctionFactory
	ScopeValue  func(*LiveScope) LiveValue
	Run         func(*LiveControlState) error
}

type LiveClosurePlan struct {
	SHA256                string `json:"sha256"`
	wrapperSource         string
	jumpBefore, jumpAfter bool
	valid                 bool
}

const liveClosureSource = `var r,l=e(n),u=e(n),_=e(n),h=v(n),t=o[2],b=o[3],d=o[4],p=function(){var f=t();f.R[3]=arguments;for(var s=0;s<arguments.length;s++)f.R[s+4]=arguments[s];return f.R[1]={_:this,R:[0],v:[],O:h,T:p,I:h==null?void 0:h.I},f.R[0]=l,b(f),f.R[2]};try{Object.defineProperty(p,"length",{value:_}),Object.defineProperty(p,"name",{value:u})}catch(w){}p[d]={X:l,O:h,u:p,I:(h==null?void 0:h.I)!==void 0?new Map(Array.from((r=n.s)!==null&&r!==void 0?r:[],function(w){return w.reverse()})).get(h==null?void 0:h.I):void 0},a(n,p)`

// The closure handler creates p=function(){...} and, for catch scopes, maps
// entries with function(w){return w.reverse()}. V8's Function.prototype.toString
// returns these exact source slices of the handler text (checked in Node).
const (
	liveClosureWrapperSource = "function(){var f=t();f.R[3]=arguments;for(var s=0;s<arguments.length;s++)f.R[s+4]=arguments[s];return f.R[1]={_:this,R:[0],v:[],O:h,T:p,I:h==null?void 0:h.I},f.R[0]=l,b(f),f.R[2]}"
	liveClosureMapperSource  = "function(w){return w.reverse()}"
)

// withLiveSource attaches a known source slice when the host factory left the
// text empty.
func withLiveSource(v LiveValue, source string) {
	if f, ok := v.Object.(*LiveFunction); ok && f.FunctionSource() == "" {
		f.SetFunctionSource(source)
	}
}

func CompileLiveClosure(source string) (LiveClosurePlan, bool) {
	p := LiveClosurePlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), valid: true}
	switch source {
	case "function(n,e,a,v,i,o){" + liveClosureSource + "}":
	case "function(n,e,a,v,i,o){" + liveClosureSource + ",n.R[0]=e(n)}":
		p.jumpAfter = true
	case "function(n,e,a,v,i,o){var r;n.R[0]=e(n);var " + liveClosureSource[len("var r,"):] + "}":
		p.jumpBefore = true
	default:
		return LiveClosurePlan{}, false
	}
	return p, true
}

func liveClosureScopeKey(scope *LiveScope) LiveValue {
	if scope == nil {
		return LivePrimitive(Undefined())
	}
	return scope.DispatchKey
}

func (p LiveClosurePlan) Execute(h LiveHandlerIO, state *LiveControlState, environment [4]LiveValue) error {
	if !p.valid || h.Read == nil || h.Store == nil || h.Scope == nil || state == nil || state.Frame == nil || h.Closures == nil {
		return fmt.Errorf("missing ordinary-frame closure runtime/readers")
	}
	read := func() (LiveValue, error) { return h.Read("value") }
	jump := func() error {
		// Assignment evaluates n.R before the operand reader can replace it.
		frame := state.Frame
		value, err := read()
		if err != nil {
			return err
		}
		frame.PC = value
		return nil
	}
	if p.jumpBefore {
		if err := jump(); err != nil {
			return err
		}
	}
	entry, err := read()
	if err != nil {
		return err
	}
	name, err := read()
	if err != nil {
		return err
	}
	length, err := read()
	if err != nil {
		return err
	}
	captured, err := h.Scope()
	if err != nil {
		return err
	}
	runtime := *h.Closures // original captures helpers after reading the scope
	if runtime.NewFunction == nil || runtime.ScopeValue == nil || runtime.Run == nil || h.ResolveGlobal == nil || h.Literal == nil {
		return fmt.Errorf("missing closure realm functions, scope identity, literals or VM runner")
	}
	var function LiveValue
	function, err = runtime.NewFunction("p", 0, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		frameArgs := append([]LiveValue(nil), args...)
		// h() creates a fresh state for every native invocation. The caller is
		// the [0] trampoline, not the creating frame's register array.
		slots, err := h.Literal(true)
		if err != nil {
			return LiveValue{}, err
		}
		if slots.Object == nil {
			return LiveValue{}, fmt.Errorf("closure slots require object storage")
		}
		invocation := &LiveControlState{Layout: state.Layout, Frame: &LiveControlFrame{
			PC: entry, Arguments: liveArgumentsRecord(frameArgs), Args: frameArgs,
			Scope: &LiveScope{This: receiver, Caller: &LiveControlFrame{PC: LivePrimitive(Number(0))}, Slots: slots.Object, Parent: captured, Callee: function, DispatchKey: liveClosureScopeKey(captured)},
		}}
		if err = runtime.Run(invocation); err != nil {
			return LiveValue{}, err
		}
		if invocation.Frame == nil {
			return LiveValue{}, fmt.Errorf("closure VM runner left no register array")
		}
		return invocation.Frame.Result, nil
	})
	if err != nil {
		return err
	}
	if function.Object == nil {
		return fmt.Errorf("closure function factory returned a primitive")
	}
	wrapperSource := p.wrapperSource
	if wrapperSource == "" {
		wrapperSource = liveClosureWrapperSource
	}
	withLiveSource(function, wrapperSource)
	define := func(key string, value LiveValue) error {
		object, err := h.ResolveGlobal("Object")
		if err != nil {
			return err
		}
		method, err := liveField(object, "defineProperty")
		if err != nil {
			return err
		}
		_, err = liveInvoke(method, object, []LiveValue{function, LivePrimitive(String(key)), liveRecord(map[string]LiveValue{"value": value})})
		return err
	}
	// Only JavaScript throws are swallowed by the original try/catch. Missing
	// Go host support remains an implementation error, not a silent JS success.
	if err = define("length", length); err == nil {
		err = define("name", name)
	}
	if err != nil {
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			return err
		}
	}
	metadata := map[string]LiveValue{"X": entry, "O": runtime.ScopeValue(captured), "u": function}
	dispatch := LivePrimitive(Undefined())
	if liveDefined(liveClosureScopeKey(captured)) {
		// Preserve new Map(Array.from(..., w => w.reverse())).get(h.I):
		// constructor capture, mutable from/reverse methods, nullish registry
		// fallback and the dispatch-key reread after all callbacks.
		constructor, err := h.ResolveGlobal("Map")
		if err != nil {
			return err
		}
		array, err := h.ResolveGlobal("Array")
		if err != nil {
			return err
		}
		from, err := liveField(array, "from")
		if err != nil {
			return err
		}
		registry := state.Registry
		if liveNullish(registry) {
			registry, err = h.Literal(true)
			if err != nil {
				return err
			}
		}
		mapper, err := runtime.NewFunction("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			item := LivePrimitive(Undefined())
			if len(args) != 0 {
				item = args[0]
			}
			reverse, err := liveField(item, "reverse")
			if err != nil {
				return LiveValue{}, err
			}
			return liveInvoke(reverse, item, nil)
		})
		if err != nil {
			return err
		}
		withLiveSource(mapper, liveClosureMapperSource)
		entries, err := liveInvoke(from, array, []LiveValue{registry, mapper})
		if err != nil {
			return err
		}
		construct, ok := constructor.Object.(LiveConstructable)
		if !ok {
			return fmt.Errorf("closure registry Map requires constructable host")
		}
		mapping, err := construct.Construct([]LiveValue{entries})
		if err != nil {
			return err
		}
		get, err := liveField(mapping, "get")
		if err != nil {
			return err
		}
		dispatch, err = liveInvoke(get, mapping, []LiveValue{liveClosureScopeKey(captured)})
		if err != nil {
			return err
		}
	}
	metadata["I"] = dispatch
	if err = function.Object.Set(runtime.MetadataKey, state.Layout.record(metadata)); err != nil {
		return err
	}
	if err = h.Store(function); err != nil {
		return err
	}
	if p.jumpAfter {
		return jump()
	}
	return nil
}
