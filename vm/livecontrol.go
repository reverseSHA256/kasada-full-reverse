package vm

import (
	"crypto/sha256"
	"fmt"
)

// LiveControlFrame retains caller identity when original return/throw helpers
// replace n.R. These fields model ordinary VM-created frame/scope records;
// Proxy replacements of the frame records require a separate host integration.
type LiveControlFrame struct {
	PC        LiveValue
	Scope     *LiveScope
	Result    LiveValue
	Arguments LiveValue
	Args      []LiveValue
	// Typed ordinary-frame storage retains sparse writes and own undefined
	// fields. Generic descriptor/accessor replacement is not modeled here.
	registers                       map[int64]LiveValue
	fast                            []LiveValue
	fastMask                        uint64
	ResultPresent, ArgumentsPresent bool
}
type LiveControlState struct {
	Layout   *LiveVMLayout
	Frame    *LiveControlFrame
	Pending  LiveValue
	Self     LiveValue
	Registry LiveValue
}

func liveTruthy(v LiveValue) bool {
	return v.Object != nil || v.Symbol != nil || toBoolean(v.Primitive)
}
func liveDefined(v LiveValue) bool {
	return v.Object != nil || v.Symbol != nil || v.Primitive.Kind != KindUndefined
}

// Internal VM completion/try records have ordinary own data properties. This is
// deliberately not a general JavaScript object implementation.
//
// args, when lazyArgs is set, backs an arguments record without building
// it: "length" and the canonical indices below len(args) read from the slice
// until written, and every write goes to values, which is consulted first.
// That is exactly a map pre-filled with "length" and strconv.Itoa(i) keys
// (records have no delete). A native closure call built that map on every
// invocation, ~65k a run (2026-10-29 alloc profile).
type liveControlRecord struct {
	values map[string]LiveValue
	// one/oneValue hold a single-field record without a map: every VM return
	// parks {"$": v}, and two maps per return was 17 MB of a solve.
	one      string
	oneValue LiveValue
	hasOne   bool
	args     []LiveValue
	lazyArgs bool
}

func (r *liveControlRecord) lookup(key string) (LiveValue, bool) {
	if r.hasOne && key == r.one {
		return r.oneValue, true
	}
	if v, ok := r.values[key]; ok {
		return v, true
	}
	if r.lazyArgs {
		if key == "length" {
			return LivePrimitive(Number(float64(len(r.args)))), true
		}
		if i, ok := liveArrayIndex(key); ok && i < uint64(len(r.args)) {
			return r.args[i], true
		}
	}
	return LiveValue{}, false
}

func (r *liveControlRecord) Get(k LiveValue) (LiveValue, error) {
	if k.Symbol != nil {
		return LiveValue{}, nil
	}
	if k.Object != nil {
		return LiveValue{}, fmt.Errorf("object property key requires host coercion")
	}
	v, _ := r.lookup(toString(k.Primitive))
	return v, nil
}
func (r *liveControlRecord) Has(k LiveValue) (bool, error) {
	if k.Symbol != nil {
		return false, nil
	}
	if k.Object != nil {
		return false, fmt.Errorf("object property key requires host coercion")
	}
	_, ok := r.lookup(toString(k.Primitive))
	return ok, nil
}
func (r *liveControlRecord) Set(k, v LiveValue) error {
	if k.Symbol != nil {
		return fmt.Errorf("internal completion record does not support symbol writes")
	}
	if k.Object != nil {
		return fmt.Errorf("object property key requires host coercion")
	}
	key := toString(k.Primitive)
	if r.hasOne && key == r.one {
		r.oneValue = v
		return nil
	}
	if r.values == nil {
		r.values = map[string]LiveValue{}
	}
	r.values[key] = v
	return nil
}

// liveArgumentsRecord is the arguments record of a call with these args,
// which the caller must not mutate below len(args) afterwards.
func liveArgumentsRecord(args []LiveValue) LiveValue {
	return LiveValue{Object: &liveControlRecord{args: args, lazyArgs: true}}
}
func liveRecord(fields map[string]LiveValue) LiveValue {
	return LiveValue{Object: &liveControlRecord{values: fields}}
}
func liveField(v LiveValue, key string) (LiveValue, error) {
	if v.Object != nil {
		return v.Object.Get(LivePrimitive(String(key)))
	}
	if v.Symbol != nil {
		return LivePrimitive(Undefined()), nil
	}
	if v.Primitive.Kind == KindNull || v.Primitive.Kind == KindUndefined {
		return LiveValue{}, fmt.Errorf("nullish property read requires original TypeError host")
	}
	return LivePrimitive(Undefined()), nil
}

// Return is the observed original j(e,n), including parked-return state. A
// pending exception is not implicitly cleared by this helper.
func (s *LiveControlState) Return(v LiveValue) error {
	if s.Frame == nil || s.Frame.Scope == nil {
		return fmt.Errorf("return has no active scope")
	}
	r := s.Frame.Scope
	r.ParkedReturn = s.Layout.recordOne("$", v)
	r.JumpTarget = LiveValue{}
	r.JumpCount = LiveValue{}
	if liveTruthy(r.Finally) {
		s.Frame.PC = r.Finally
	} else {
		s.Frame = r.Caller
		if s.Frame == nil {
			return fmt.Errorf("return has no caller registers")
		}
		s.Frame.Result = v
		s.Frame.ResultPresent = true
	}
	return nil
}

// Throw is the observed original D(e,n). Only S (catch) intercepts it: a finally
// address alone does not. Unwinding retains the thrown value's object identity.
func (s *LiveControlState) Throw(v LiveValue) error {
	for s.Frame != nil && s.Frame.Scope != nil {
		r := s.Frame.Scope
		if liveTruthy(r.Catch) {
			s.Pending = s.Layout.record(map[string]LiveValue{"$": v})
			s.Frame.PC = r.Catch
			return nil
		}
		s.Frame = r.Caller
	}
	return &LiveThrown{Value: v}
}

type LiveControlPlan struct {
	SHA256     string `json:"sha256"`
	opcode     int
	recordKind string
	valid      bool
}

func CompileLiveControl(source string) (LiveControlPlan, bool) {
	p := LiveControlPlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))), valid: true}
	switch source {
	case "function(n,e,a,v,i,o){var r=o[0],l=o[1],u=e(n);l(n,r(n,u))}":
		p.opcode = 2057
	case "function(n,e,a,v,i,o){a(n,i[3])}":
		p.opcode = 13
	case "function(n,e,a,v,i,o){var a=e(n);n.R[1].y=a}":
		p.opcode = 14
	case "function(n,e,a,v,i,o){var i=e(n),o=v(n);if(o){var r=o.v[i];o.v[i]=void 0;var l=o.g!==void 0||o.j!==void 0||n.U!==void 0;l||!r||(o.g=r.a,o.j=r.o,o.p=r.i)}}":
		p.opcode = 35
	case "function(n,e,a,v,i,o){a(n,i[1][1])}":
		p.opcode = 37
	case "function(n,e,a,v,i,o){var r=o[0],l=e(n);r(n,l)}":
		p.opcode = 39
	case "function(n,e,a,v,i,o){a(n,i[0])}":
		p.opcode = 58
	case "function(n,e,a,v,i,o){a(n,n.R[1]._)}":
		p.opcode = 62
	case "function(n,e,a,v,i,o){var r=o[1],l=e(n);r(n,l)}":
		p.opcode = 66
	case "function(n,e,a,v,i,o){var i=e(n),o=v(n);o.v[i]={a:o.g,o:o.j,i:o.p},o.g=void 0,o.j=void 0,o.p=void 0}":
		p.opcode = 74
	case "function(n,e,a,v,i,o){a(n,n)}":
		p.opcode = 76
	case "function(n,e,a,v,i,o){var r=o[0];r(n,void 0)}":
		p.opcode = 77
	case "function(n,e,a,v,i,o){var r=o[0],l=o[1],u=e(n),_=v(n),h=_==null?void 0:_.v[u];_&&(_.v[u]=void 0),n.U?(_&&(_.j=void 0,_.p=void 0),l(n,n.U.$)):(_==null?void 0:_.j)!==void 0?(_.p=_.p-1,_.p===0?(n.R[0]=_.j,_.j=void 0,_.p=void 0):n.R[0]=_.y):_!=null&&_.g?r(n,_.g.$):h&&l(n,h.$)}":
		p.opcode = 86
	case "function(n,e,a,v,i,o){n.U=void 0}":
		p.opcode = 94
	case "function(n,e,a,v,i,o){var i=e(n),o=v(n),r=o.T;o.v[i]=r}":
		p.opcode = 104
	case "function(n,e,a,v,i,o){e(n)?n.R[0]=e(n):e(n)}":
		p.opcode = 113
	case "function(n,e,a,v,i,o){e(n)?e(n):n.R[0]=e(n)}":
		p.opcode = 115
	case "function(n,e,a,v,i,o){return null}":
		p.opcode = 125
	case "function(n,e,a,v,i,o){n.R[0]=e(n)}":
		p.opcode = 140
	case "function(n,e,a,v,i,o){a(n,i[1][0])}":
		p.opcode = 160
	case "function(n,e,a,v,i,o){var i=e(n),o=v(n);o.v[i]=n.U,n.U=void 0}":
		p.opcode = 165
	case "function(n,e,a,v,i,o){a(n,n.U&&n.U.$)}":
		p.opcode = 168
	case "function(n,e,a,v,i,o){var a=e(n);n.R[1].S=a}":
		p.opcode = 187
	case "function(n,e,a,v,i,o){var i=\"activeModel\";n.R[0]=e(n);var o=v(n),r=e(n);a(n,{l:i,X:r,O:o})}":
		p.opcode = 2147
		p.recordKind = "activeModel"
	case "function(n,e,a,v,i,o){var i=\"module\";n.R[0]=e(n);var o=v(n),r=e(n);a(n,{l:i,X:r,O:o})}":
		p.opcode = 2148
		p.recordKind = "module"
	// Build 904 slot 142: write one property onto the realm[3] object (the
	// dispatch handler pool) and then store that object. Observed in Node and
	// goja (vm/testdata/livecontrol904-original.json); a refused write is
	// silent because the decoded handler body is sloppy mode.
	case "function(n,e,a,v,i,o){i[3][e(n)]=e(n),a(n,i[3])}":
		p.opcode = 1142
	default:
		if literal, ok := liveHandlerLiteral(source, liveLiteralRecordShape); ok {
			p.opcode, p.recordKind = 2149, literal
			return p, true
		}
		p.valid = false
		return p, false
	}
	return p, true
}

func (p LiveControlPlan) Execute(s *LiveControlState, h LiveHandlerIO, environment [4]LiveValue) (halt bool, err error) {
	if !p.valid || s == nil || s.Frame == nil {
		return false, fmt.Errorf("invalid live control plan/state")
	}
	read := func() (LiveValue, error) {
		if h.Read == nil {
			return LiveValue{}, fmt.Errorf("missing value reader")
		}
		return h.Read("value")
	}
	store := func(v LiveValue) error {
		if h.Store == nil {
			return fmt.Errorf("missing destination reader")
		}
		return h.Store(v)
	}
	getScope := func() (*LiveScope, error) {
		if h.Scope == nil {
			return nil, fmt.Errorf("missing scope reader")
		}
		return h.Scope()
	}
	switch p.opcode {
	case 2057:
		value, err := read()
		if err != nil {
			return false, err
		}
		if err = s.Return(value); err != nil {
			return false, err
		}
		return false, s.Throw(LivePrimitive(Undefined()))
	case 13, 58:
		return false, store(environment[map[int]int{13: 3, 58: 0}[p.opcode]])
	case 1142:
		key, err := read()
		if err != nil {
			return false, err
		}
		value, err := read()
		if err != nil {
			return false, err
		}
		if err = liveSetProperty(h, environment[3], key, value); err != nil {
			return false, err
		}
		return false, store(environment[3])
	case 37, 160:
		k := "0"
		if p.opcode == 37 {
			k = "1"
		}
		value, err := liveField(environment[1], k)
		if err != nil {
			return false, err
		}
		return false, store(value)
	case 62:
		if s.Frame.Scope == nil {
			return false, fmt.Errorf("missing this scope")
		}
		return false, store(s.Frame.Scope.This)
	case 76:
		return false, store(s.Self)
	case 125:
		return true, nil
	case 94:
		s.Pending = LiveValue{}
	case 168:
		value := s.Pending
		if liveTruthy(value) {
			value, err = s.Layout.field(s.Pending, "$")
			if err != nil {
				return false, err
			}
		}
		return false, store(value)
	case 14, 187:
		value, err := read()
		if err != nil {
			return false, err
		}
		if s.Frame.Scope == nil {
			return false, fmt.Errorf("missing control scope")
		}
		if p.opcode == 14 {
			s.Frame.Scope.Finally = value
		} else {
			s.Frame.Scope.Catch = value
		}
	case 140:
		frame := s.Frame
		value, err := read()
		if err != nil {
			return false, err
		}
		frame.PC = value
	case 2147, 2148, 2149:
		frame := s.Frame
		target, err := read()
		if err != nil {
			return false, err
		}
		frame.PC = target
		scope, err := getScope()
		if err != nil {
			return false, err
		}
		if h.Closures == nil || h.Closures.ScopeValue == nil || h.Literal == nil {
			return false, fmt.Errorf("activeModel requires scope identity and object literal hosts")
		}
		value, err := read()
		if err != nil {
			return false, err
		}
		record, err := h.Literal(false)
		if err != nil {
			return false, err
		}
		if record.Object == nil {
			return false, fmt.Errorf("activeModel object literal requires an object")
		}
		fields := []struct {
			key   string
			value LiveValue
		}{
			{"l", LivePrimitive(String(p.recordKind))},
			{s.Layout.OriginalKey("X"), value},
			{s.Layout.OriginalKey("O"), h.Closures.ScopeValue(scope)},
		}
		for _, field := range fields {
			if err = liveSetProperty(h, record, LivePrimitive(String(field.key)), field.value); err != nil {
				return false, err
			}
		}
		return false, store(record)
	case 113, 115:
		condition, err := read()
		if err != nil {
			return false, err
		}
		take := liveTruthy(condition)
		if p.opcode == 115 {
			take = !take
		}
		frame := s.Frame
		target, err := read()
		if err != nil {
			return false, err
		}
		if take {
			frame.PC = target
		}
	case 39, 66:
		value, err := read()
		if err != nil {
			return false, err
		}
		if p.opcode == 39 {
			return false, s.Return(value)
		}
		return false, s.Throw(value)
	case 77:
		return false, s.Return(LivePrimitive(Undefined()))
	case 35, 74, 86, 104, 165:
		key, err := read()
		if err != nil {
			return false, err
		}
		scope, err := getScope()
		if err != nil {
			return false, err
		}
		if scope == nil && p.opcode != 35 && p.opcode != 86 {
			return false, fmt.Errorf("missing control slot scope")
		}
		if scope != nil && scope.Slots == nil {
			return false, fmt.Errorf("missing control scope storage")
		}
		if p.opcode == 104 {
			return false, scope.Slots.Set(key, scope.Callee)
		}
		if p.opcode == 165 {
			if err = scope.Slots.Set(key, s.Pending); err != nil {
				return false, err
			}
			s.Pending = LiveValue{}
			return false, nil
		}
		if p.opcode == 74 {
			saved := s.Layout.record(map[string]LiveValue{"a": scope.ParkedReturn, "o": scope.JumpTarget, "i": scope.JumpCount})
			if err = scope.Slots.Set(key, saved); err != nil {
				return false, err
			}
			scope.ParkedReturn = LiveValue{}
			scope.JumpTarget = LiveValue{}
			scope.JumpCount = LiveValue{}
			return false, nil
		}
		var saved LiveValue
		if scope != nil {
			saved, err = scope.Slots.Get(key)
			if err != nil {
				return false, err
			}
			if err = scope.Slots.Set(key, LiveValue{}); err != nil {
				return false, err
			}
		}
		if p.opcode == 35 {
			if scope != nil && !liveDefined(scope.ParkedReturn) && !liveDefined(scope.JumpTarget) && !liveDefined(s.Pending) && liveTruthy(saved) {
				scope.ParkedReturn, err = s.Layout.field(saved, "a")
				if err != nil {
					return false, err
				}
				scope.JumpTarget, err = s.Layout.field(saved, "o")
				if err != nil {
					return false, err
				}
				scope.JumpCount, err = s.Layout.field(saved, "i")
				return false, err
			}
			return false, nil
		}
		if liveTruthy(s.Pending) {
			if scope != nil {
				scope.JumpTarget = LiveValue{}
				scope.JumpCount = LiveValue{}
			}
			value, err := s.Layout.field(s.Pending, "$")
			if err != nil {
				return false, err
			}
			return false, s.Throw(value)
		}
		if scope != nil && liveDefined(scope.JumpTarget) {
			if scope.JumpCount.Object != nil || scope.JumpCount.Symbol != nil {
				return false, fmt.Errorf("jump count object coercion requires host")
			}
			scope.JumpCount = LivePrimitive(binary("-", scope.JumpCount.Primitive, Number(1)))
			if strictEqual(scope.JumpCount.Primitive, Number(0)) {
				s.Frame.PC = scope.JumpTarget
				scope.JumpTarget = LiveValue{}
				scope.JumpCount = LiveValue{}
			} else {
				s.Frame.PC = scope.Finally
			}
			return false, nil
		}
		if scope != nil && liveTruthy(scope.ParkedReturn) {
			value, err := s.Layout.field(scope.ParkedReturn, "$")
			if err != nil {
				return false, err
			}
			return false, s.Return(value)
		}
		if liveTruthy(saved) {
			value, err := s.Layout.field(saved, "$")
			if err != nil {
				return false, err
			}
			return false, s.Throw(value)
		}
	default:
		return false, fmt.Errorf("unsupported live control opcode")
	}
	return false, nil
}
