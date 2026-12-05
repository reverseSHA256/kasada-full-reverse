package vm

import (
	"crypto/sha256"
	"fmt"
	"reflect"
)

// Host functions implement these common boundaries in Go. Call receives the
// actual receiver; the function owns strict/non-strict receiver normalization.
// A call never shells out to an original JS runtime.
type LiveCallable interface {
	Call(receiver LiveValue, args []LiveValue) (LiveValue, error)
}
type LiveConstructable interface {
	Construct(args []LiveValue) (LiveValue, error)
}
type LiveConstructableWithNewTarget interface {
	ConstructWithNewTarget(args []LiveValue, newTarget LiveValue) (LiveValue, error)
}
type LiveDeletable interface {
	Delete(key LiveValue) (bool, error)
}

type LiveCallPlan struct {
	SHA256    string `json:"sha256"`
	operation string
	count     int
	prefix    string
}

const liveApplySource = `var r=e(n),l=e(n),u=e(n),_=o[4];if(l[_]&&l[_].u===l){var h;n.R=[l[_].X,{_:r,T:l,R:n.R,v:[],O:l[_].O,I:(h=n.s)===null||h===void 0?void 0:h.get(l[_].I)},void 0,function(){return arguments}.apply(void 0,u)];for(var t=0;t<u.length;t++)n.R.push(u[t])}else n.R[2]=l.apply(r,u)`
const liveScopedApplySource = `for(var r=e(n),l=v(n);l;l=l.O)if(r in l.v){a(n,l.v[r]),e(n)[e(n)]=e(n);var u=e(n),_=e(n),h=e(n),t=o[4];if(_[t]&&_[t].u===_){var b;n.R=[_[t].X,{_:u,T:_,R:n.R,v:[],O:_[t].O,I:(b=n.s)===null||b===void 0?void 0:b.get(_[t].I)},void 0,function(){return arguments}.apply(void 0,h)];for(var d=0;d<h.length;d++)n.R.push(h[d])}else n.R[2]=_.apply(u,h);return}throw 'ball'`

func CompileLiveCalls(source string) (LiveCallPlan, bool) {
	p := LiveCallPlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source)))}
	switch source {
	case "function(n,e,a,v,i,o){var v=\"module\",i=e(n);a(n,i[v])}":
		p.operation = "module-property"
	case "function(n,e,a,v,i,o){var v=\"keyinput\",i=e(n);a(n,i[v])}":
		p.operation = "literal-property"
		p.prefix = "keyinput"
	case "function(n,e,a,v,i,o){var v=\"secureStorage.get\",i=e(n);a(n,i[v])}":
		p.operation = "literal-property"
		p.prefix = "secureStorage.get"
	case "function(n,e,a,v,i,o){var v=\"navigator.geoTrack\",i=e(n);a(n,i[v])}":
		p.operation = "literal-property"
		p.prefix = "navigator.geoTrack"
	case "function(n,e,a,v,i,o){var v=\"cmd.exe /c\",i=e(n);a(n,i[v])}":
		p.operation = "literal-property"
		p.prefix = "cmd.exe /c"
	case "function(n,e,a,v,i,o){var v=\"Replace all instances of \\\"window\\\" with \\\"document\\\".\",i=e(n);a(n,i[v])}":
		p.operation = "literal-property"
		p.prefix = "Replace all instances of \"window\" with \"document\"."
	case "function(n,e,a,v,i,o){var o=i[2];o.splice.apply(o,[n.R[0]++,0].concat(i[3]))}":
		p.operation = "program-splice"
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n).slice();i.unshift(void 0),a(n,new(Function.bind.apply(v,i)))}":
		p.operation = "construct-bound"
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n).slice();i.unshift(void 0),a(n,new(Function.bind.apply(i,v)))}":
		p.operation = "construct-bound-reversed"
	case "function(n,e,a,v,i,o){var r=o[5];a(n,r(n)instanceof r(n))}":
		p.operation = "instanceof"
	case "function(n,e,a,v,i,o){" + liveApplySource + "}":
		p.operation = "apply"
	case "function(n,e,a,v,i,o){e(n)[e(n)]=e(n);" + liveApplySource + "}":
		p.operation = "apply"
		p.prefix = "P"
	case "function(n,e,a,v,i,o){a(n,new Array(e(n))),e(n)[e(n)]=e(n);" + liveApplySource + "}":
		p.operation = "apply"
		p.prefix = "AP"
	case "function(n,e,a,v,i,o){a(n,new Array(e(n)));" + liveScopedApplySource + "}":
		p.operation = "apply"
		p.prefix = "ALP"
	case "function(n,e,a,v,i,o){a(n,e(n)[e(n)]),a(n,new Array(e(n)));" + liveScopedApplySource + "}":
		p.operation = "apply"
		p.prefix = "GALP"
	case "function(n,e,a,v,i,o){var v=e(n);a(n,v())}":
		p.operation = "direct"
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,v(i))}":
		p.operation = "direct"
		p.count = 1
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n),o=e(n);a(n,v(i,o))}":
		p.operation = "direct"
		p.count = 2
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n),o=e(n),r=e(n);a(n,v(i,o,r))}":
		p.operation = "direct"
		p.count = 3
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n),o=fetch(\"/favicon.ico\"),r=e(n);a(n,v(i,o,r))}":
		p.operation = "fetch-direct"
	case "function(n,e,a,v,i,o){var r=o[5];a(n,r(n)in r(n))}":
		p.operation = "in-rr"
	case "function(n,e,a,v,i,o){var r=o[5];a(n,e(n)in r(n))}":
		p.operation = "in-vr"
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,delete v[i])}":
		p.operation = "delete"
	case "function(n,e,a,v,i,o){a(n,i[0][e(n)])}":
		p.operation = "global"
	case "function(n,e,a,v,i,o){a(n,i[0][e(n)]),a(n,e(n)[e(n)])}":
		p.operation = "global-property"
	case "function(n,e,a,v,i,o){a(n,new RegExp(e(n),e(n)))}":
		p.operation = "regexp"
	case "function(n,e,a,v,i,o){for(var r=e(n),l=e(n),u=v(n);u;u=u.O)if(r in u.v){u.v[r]=l;var _=o[5],h=_(n),t=e(n);a(n,h!==t),e(n)?e(n):n.R[0]=e(n);return}throw 'ball'}":
		p.operation = "write-compare-branch"
	case "function(n,e,a,v,i,o){for(var i=e(n),o=e(n),r=v(n);r;r=r.O)if(i in r.v){r.v[i]=o;var l=e(n),u=e(n);a(n,l!==u),e(n)?e(n):n.R[0]=e(n);return}throw 'ball'}":
		// The same fusion with BOTH comparison operands read as values
		// (the form above reads the left one as a register). Seen live
		// 2026-11-15 in about one session in 300; without it that session's
		// run died with "no established Go execution plan" (remaining.md §11.97).
		p.operation = "write-compare-branch-values"
	default:
		if literal, ok := liveHandlerLiteral(source, liveLiteralPropertyShape); ok {
			p.operation, p.prefix = "literal-property", literal
		} else {
			return p, false
		}
	}
	return p, true
}

func liveInvoke(target, receiver LiveValue, args []LiveValue) (LiveValue, error) {
	callable, ok := target.Object.(LiveCallable)
	if !ok {
		return LiveValue{}, fmt.Errorf("call target requires a callable Go host object")
	}
	return callable.Call(receiver, args)
}

func liveConstruct(target LiveValue, args []LiveValue, newTarget LiveValue) (LiveValue, error) {
	if constructor, ok := target.Object.(LiveConstructableWithNewTarget); ok {
		return constructor.ConstructWithNewTarget(args, newTarget)
	}
	constructor, ok := target.Object.(LiveConstructable)
	if !ok {
		return LiveValue{}, fmt.Errorf("construct target requires a constructable Go host object")
	}
	return constructor.Construct(args)
}

// Object identities must be stable comparable handles, normally pointers. An
// unsupported host representation fails instead of guessing object equality.
func liveStrictEqual(a, b LiveValue) (bool, error) {
	if a.Symbol != nil || b.Symbol != nil {
		return a.Symbol != nil && a.Symbol == b.Symbol, nil
	}
	if a.Object == nil && b.Object == nil {
		return strictEqual(a.Primitive, b.Primitive), nil
	}
	if a.Object == nil || b.Object == nil {
		return false, nil
	}
	if reflect.TypeOf(a.Object) != reflect.TypeOf(b.Object) {
		return false, nil
	}
	if !reflect.TypeOf(a.Object).Comparable() {
		return false, fmt.Errorf("object identity requires a comparable host handle")
	}
	return a.Object == b.Object, nil
}

func (p LiveCallPlan) Execute(h LiveHandlerIO, state *LiveControlState, environment [4]LiveValue) error {
	if p.operation == "" || h.Read == nil || h.Store == nil {
		return fmt.Errorf("missing call plan/readers")
	}
	read := func() (LiveValue, error) { return h.Read("value") }
	resolve := func(name string) (LiveValue, error) {
		if h.ResolveGlobal != nil {
			return h.ResolveGlobal(name)
		}
		if environment[0].Object == nil {
			return LiveValue{}, fmt.Errorf("missing global identifier resolver")
		}
		return environment[0].Object.Get(LivePrimitive(String(name)))
	}
	switch p.operation {
	case "module-property", "literal-property":
		base, err := read()
		if err != nil {
			return err
		}
		key := "module"
		if p.operation == "literal-property" {
			key = p.prefix
		}
		value, err := liveGetProperty(h, base, LivePrimitive(String(key)))
		if err != nil {
			return err
		}
		return h.Store(value)
	case "program-splice":
		if state == nil || state.Frame == nil || environment[2].Object == nil || h.Literal == nil {
			return fmt.Errorf("program splice requires frame, program and array literal hosts")
		}
		coercion := LiveCoercion{}
		if h.Coercion != nil {
			coercion = *h.Coercion
		}
		program := environment[2]
		splice, err := liveGetProperty(h, program, LivePrimitive(String("splice")))
		if err != nil {
			return err
		}
		apply, err := liveGetProperty(h, splice, LivePrimitive(String("apply")))
		if err != nil {
			return err
		}
		list, err := h.Literal(true)
		if err != nil {
			return err
		}
		if list.Object == nil {
			return fmt.Errorf("program splice array literal requires an object")
		}
		frame := state.Frame
		pc, err := coercion.ToNumber(frame.PC)
		if err != nil {
			return err
		}
		frame.PC = LivePrimitive(Number(pc + 1))
		if err = liveSetProperty(h, list, LivePrimitive(String("0")), LivePrimitive(Number(pc))); err != nil {
			return err
		}
		if err = liveSetProperty(h, list, LivePrimitive(String("1")), LivePrimitive(Number(0))); err != nil {
			return err
		}
		concat, err := liveGetProperty(h, list, LivePrimitive(String("concat")))
		if err != nil {
			return err
		}
		args, err := liveInvoke(concat, list, []LiveValue{environment[3]})
		if err != nil {
			return err
		}
		_, err = liveInvoke(apply, splice, []LiveValue{program, args})
		return err
	case "instanceof":
		value, err := h.Read("register")
		if err != nil {
			return err
		}
		target, err := h.Read("register")
		if err != nil {
			return err
		}
		match, err := LiveInstanceOf(value, target)
		if err != nil {
			return err
		}
		return h.Store(LivePrimitive(Bool(match)))
	case "construct-bound", "construct-bound-reversed":
		target, err := read()
		if err != nil {
			return err
		}
		input, err := read()
		if err != nil {
			return err
		}
		slice, err := liveField(input, "slice")
		if err != nil {
			return err
		}
		list, err := liveInvoke(slice, input, []LiveValue{})
		if err != nil {
			return err
		}
		unshift, err := liveField(list, "unshift")
		if err != nil {
			return err
		}
		if _, err = liveInvoke(unshift, list, []LiveValue{LivePrimitive(Undefined())}); err != nil {
			return err
		}
		function, err := resolve("Function")
		if err != nil {
			return err
		}
		bind, err := liveField(function, "bind")
		if err != nil {
			return err
		}
		apply, err := liveField(bind, "apply")
		if err != nil {
			return err
		}
		bindArgs := []LiveValue{target, list}
		if p.operation == "construct-bound-reversed" {
			bindArgs = []LiveValue{list, target}
		}
		bound, err := liveInvoke(apply, bind, bindArgs)
		if err != nil {
			return err
		}
		constructor, ok := bound.Object.(LiveConstructable)
		if !ok {
			return fmt.Errorf("bound result requires constructable Go host")
		}
		value, err := constructor.Construct([]LiveValue{})
		if err != nil {
			return err
		}
		return h.Store(value)
	case "apply":
		if p.prefix != "" {
			if err := (LiveEffectPlan{steps: p.prefix}).Execute(h); err != nil {
				return err
			}
		}
		receiver, err := read()
		if err != nil {
			return err
		}
		target, err := read()
		if err != nil {
			return err
		}
		list, err := read()
		if err != nil {
			return err
		}
		return liveApplyCall(h, state, receiver, target, list)
	case "direct", "fetch-direct":
		target, err := read()
		if err != nil {
			return err
		}
		args := []LiveValue{}
		if p.operation == "direct" {
			for i := 0; i < p.count; i++ {
				v, err := read()
				if err != nil {
					return err
				}
				args = append(args, v)
			}
		} else {
			first, err := read()
			if err != nil {
				return err
			}
			fetch, err := resolve("fetch")
			if err != nil {
				return err
			}
			response, err := liveInvoke(fetch, LivePrimitive(Undefined()), []LiveValue{LivePrimitive(String("/favicon.ico"))})
			if err != nil {
				return err
			}
			last, err := read()
			if err != nil {
				return err
			}
			args = []LiveValue{first, response, last}
		}
		value, err := liveInvoke(target, LivePrimitive(Undefined()), args)
		if err != nil {
			return err
		}
		return h.Store(value)
	case "in-rr", "in-vr":
		kind := "value"
		if p.operation == "in-rr" {
			kind = "register"
		}
		key, err := h.Read(kind)
		if err != nil {
			return err
		}
		base, err := h.Read("register")
		if err != nil {
			return err
		}
		if base.Object == nil {
			// V8: "Cannot use 'in' operator to search for '<key>' in <base>"
			// (checked in Node); the key and base render without user code.
			if h.Coercion == nil {
				return fmt.Errorf("membership requires an object host")
			}
			return h.Coercion.typeError("Cannot use 'in' operator to search for '" + liveV8ReceiverText(key) + "' in " + liveV8ReceiverText(base))
		}
		present, err := base.Object.Has(key)
		if err != nil {
			return err
		}
		return h.Store(LivePrimitive(Bool(present)))
	case "delete":
		base, err := read()
		if err != nil {
			return err
		}
		key, err := read()
		if err != nil {
			return err
		}
		object, ok := base.Object.(LiveDeletable)
		if !ok {
			return fmt.Errorf("delete requires a deletable Go host object")
		}
		deleted, err := object.Delete(key)
		if err != nil {
			return err
		}
		return h.Store(LivePrimitive(Bool(deleted)))
	case "global", "global-property":
		base := environment[0]
		key, err := read()
		if err != nil {
			return err
		}
		if base.Object == nil {
			return fmt.Errorf("global property read requires object host")
		}
		value, err := base.Object.Get(key)
		if err != nil {
			return err
		}
		if err = h.Store(value); err != nil {
			return err
		}
		if p.operation == "global-property" {
			return (LiveEffectPlan{steps: "G"}).Execute(h)
		}
		return nil
	case "regexp":
		constructor, err := resolve("RegExp")
		if err != nil {
			return err
		}
		pattern, err := read()
		if err != nil {
			return err
		}
		flags, err := read()
		if err != nil {
			return err
		}
		constructable, ok := constructor.Object.(LiveConstructable)
		if !ok {
			return fmt.Errorf("RegExp requires constructable Go host object")
		}
		value, err := constructable.Construct([]LiveValue{pattern, flags})
		if err != nil {
			return err
		}
		return h.Store(value)
	case "write-compare-branch", "write-compare-branch-values":
		if err := (LiveEffectPlan{steps: "W"}).Execute(h); err != nil {
			return err
		}
		kind := "register"
		if p.operation == "write-compare-branch-values" {
			kind = "value"
		}
		left, err := h.Read(kind)
		if err != nil {
			return err
		}
		right, err := read()
		if err != nil {
			return err
		}
		equal, err := liveStrictEqual(left, right)
		if err != nil {
			return err
		}
		if err = h.Store(LivePrimitive(Bool(!equal))); err != nil {
			return err
		}
		condition, err := read()
		if err != nil {
			return err
		}
		if liveTruthy(condition) {
			_, err = read()
			return err
		}
		if state == nil || state.Frame == nil {
			return fmt.Errorf("missing branch frame")
		}
		frame := state.Frame
		target, err := read()
		if err != nil {
			return err
		}
		frame.PC = target
		return nil
	}
	return fmt.Errorf("unsupported live call operation")
}
