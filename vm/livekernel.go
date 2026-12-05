package vm

import (
	"errors"
	"fmt"
	"math"
	"sort"
)

// LiveKernel runs source-bound plans with the actual mutable dispatch lookup.
// It models VM-owned ordinary frames. Replacing frame/scope records with exotic
// objects, mutating reader intrinsics, and browser/realm facilities still need
// explicit hosts; unsupported Go operations never become catchable JS throws.
type LiveKernel struct {
	words       []int64
	table       []uint16
	dispatch    LiveObject
	host        LiveHandlerIO
	environment [4]LiveValue
	// Limit is an optional resource bound, including nested native VM calls.
	// Exhaustion is a Go error, outside the original JS exception mechanism.
	Limit uint64
	// TotalLimit bounds every step across all top-level runs (timers and
	// async callbacks re-enter at depth 0 and reset the per-run count).
	TotalLimit uint64
	Observe    func(*LiveKernelStep)
	// SkipOperandReads disables diagnostic operand retention. It does not skip
	// the reads themselves or change their order, values, or error handling.
	SkipOperandReads bool
	// ReuseSteps recycles step records instead of allocating one per step
	// (~900k a solve, a quarter of all bytes). It only applies while
	// SkipOperandReads is set. Each nesting level owns its own ring of
	// liveStepRing records, so a step still live in an outer Run is never
	// handed to an inner one. An Observe that keeps step pointers may rely
	// only on the most recent liveStepRing steps of each level.
	ReuseSteps bool
	// Tags selects the build.s operand tag words. NewLiveKernel defaults to the
	// 522 profile; a 904 program must set Live904OperandTags().
	Tags  LiveOperandTags
	depth int
	steps uint64
	total uint64
	// handlers is the handler source running at each nesting level, outer
	// first: a shadow of the JS call stack the original m() loops build.
	handlers []string
	// stepRings[level] is that nesting level's recycled step ring.
	stepRings [][]LiveKernelStep
	stepNext  []int
}

// liveStepRing must exceed any step ring an observer keeps (live904run: 160).
const liveStepRing = 256

type LiveKernelStep struct {
	PC, Opcode         LiveValue
	Frame, FrameAfter  *LiveControlFrame
	NextPC             LiveValue
	Source             string
	Reads              []LiveKernelRead
	Halt               bool
	Error, LookupError error
}
type LiveKernelRead struct {
	Kind           string
	PC, End, Value LiveValue
	Error          error
}

func NewLiveKernel(words []int64, table []uint16, dispatch LiveObject, host LiveHandlerIO, environment [4]LiveValue) (*LiveKernel, error) {
	if dispatch == nil || len(words) == 0 {
		return nil, fmt.Errorf("kernel requires program and mutable dispatcher")
	}
	return &LiveKernel{words: append([]int64(nil), words...), table: append([]uint16(nil), table...), dispatch: dispatch, host: host, environment: environment, Tags: Live522OperandTags()}, nil
}

func (k *LiveKernel) coercion() LiveCoercion {
	if k.host.Coercion != nil {
		return *k.host.Coercion
	}
	return LiveCoercion{}
}
func (k *LiveKernel) word(index float64) LiveValue {
	if index < 0 || index >= float64(len(k.words)) || math.Trunc(index) != index || math.IsNaN(index) {
		return LivePrimitive(Undefined())
	}
	return LivePrimitive(Number(float64(k.words[int(index)])))
}
func (k *LiveKernel) advance(frame *LiveControlFrame) (LiveValue, error) {
	if frame == nil {
		return LiveValue{}, fmt.Errorf("missing VM register array")
	}
	var n float64
	if pc := frame.PC; pc.Object == nil && pc.Symbol == nil && pc.Primitive.Kind == KindNumber {
		// The PC is a number on every ordinary step; only a program that
		// stores something else in R[0] needs the coercion.
		n = pc.Primitive.Num
	} else {
		var err error
		if n, err = k.coercion().ToNumber(frame.PC); err != nil {
			return LiveValue{}, err
		}
	}
	frame.PC = LivePrimitive(Number(n + 1))
	return k.word(n), nil
}

func (k *LiveKernel) register(frame *LiveControlFrame, index int64) (LiveValue, error) {
	if frame == nil {
		return LiveValue{}, fmt.Errorf("missing VM register array")
	}
	switch index {
	case 0:
		return frame.PC, nil
	case 1:
		if frame.Scope == nil {
			return LivePrimitive(Undefined()), nil
		}
		if k.host.Closures == nil || k.host.Closures.ScopeValue == nil {
			return LiveValue{}, fmt.Errorf("scope identity host missing")
		}
		return k.host.Closures.ScopeValue(frame.Scope), nil
	case 2:
		return frame.Result, nil
	case 3:
		return frame.Arguments, nil
	}
	if value, ok := frame.registerValue(index); ok {
		return value, nil
	}
	if index >= 4 && index-4 < int64(len(frame.Args)) {
		return frame.Args[index-4], nil
	}
	return LivePrimitive(Undefined()), nil
}

// SetRegister retains sparse own writes, including an explicitly assigned
// undefined value. It does not allocate an array up to a potentially huge key.
func (k *LiveKernel) SetRegister(frame *LiveControlFrame, index int64, value LiveValue) error {
	if frame == nil {
		return fmt.Errorf("missing VM register array")
	}
	switch index {
	case 0:
		frame.PC = value
	case 1:
		if liveNullish(value) {
			return fmt.Errorf("replacing the VM scope field requires generic frame support")
		}
		carrier, ok := value.Object.(LiveScopeCarrier)
		if !ok {
			return fmt.Errorf("replacement VM scope has no retained identity")
		}
		frame.Scope = carrier.VMScope()
	case 2:
		frame.Result = value
		frame.ResultPresent = true
	case 3:
		frame.Arguments = value
		frame.ArgumentsPresent = true
	default:
		frame.setRegister(index, value)
	}
	return nil
}

func (k *LiveKernel) Register(frame *LiveControlFrame, index int64) (LiveValue, error) {
	return k.register(frame, index)
}

// OwnRegisterIndices exposes only the retained ordinary frame's own numeric
// fields for evidence snapshots. It does not inspect values or invoke callbacks.
func (k *LiveKernel) OwnRegisterIndices(frame *LiveControlFrame) []int64 {
	if frame == nil {
		return nil
	}
	indices := map[int64]bool{0: true}
	if frame.Scope != nil {
		indices[1] = true
	}
	if frame.ResultPresent || liveDefined(frame.Result) {
		indices[2] = true
	}
	if frame.ArgumentsPresent || liveDefined(frame.Arguments) {
		indices[3] = true
	}
	for i := range frame.Args {
		indices[int64(i)+4] = true
	}
	for _, i := range frame.registerIndices() {
		indices[i] = true
	}
	out := make([]int64, 0, len(indices))
	for i := range indices {
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (k *LiveKernel) read(state *LiveControlState, kind string) (LiveValue, error) {
	frame := state.Frame
	word, err := k.advance(frame)
	if err != nil {
		return LiveValue{}, err
	}
	if kind == "register" {
		return k.register(frame, int64(int32(toUint32(toNumber(word.Primitive))))>>5)
	}
	if kind != "value" {
		return LiveValue{}, fmt.Errorf("unsupported kernel reader %q", kind)
	}
	n := toNumber(word.Primitive)
	bits := int32(toUint32(n))
	if bits&1 != 0 {
		return LivePrimitive(Number(float64(bits >> 1))), nil
	}
	switch n {
	case float64(k.Tags.String):
		length, err := k.advance(frame)
		if err != nil {
			return LiveValue{}, err
		}
		offset, err := k.advance(frame)
		if err != nil {
			return LiveValue{}, err
		}
		// Original P.W uses String.prototype.slice, including negative/clamped
		// bounds. Its operands are numbers from the immutable program array.
		start := liveSliceBound(toNumber(offset.Primitive), len(k.table))
		end := liveSliceBound(toNumber(offset.Primitive)+toNumber(length.Primitive), len(k.table))
		if end < start {
			end = start
		}
		return LivePrimitive(String(UTF16String(k.table[start:end]))), nil
	case float64(k.Tags.Double):
		hi, err := k.advance(frame)
		if err != nil {
			return LiveValue{}, err
		}
		lo, err := k.advance(frame)
		if err != nil {
			return LiveValue{}, err
		}
		r, f := toNumber(hi.Primitive), toNumber(lo.Primitive)
		sign := 1.0
		if toUint32(r)&0x80000000 != 0 {
			sign = -1
		}
		exponent := int((toUint32(r) & 0x7ff00000) >> 20)
		mantissa := float64(toUint32(r)&0xfffff) * math.Exp2(32)
		if f < 0 {
			f += math.Exp2(32)
		}
		mantissa += f
		if exponent == 2047 {
			if mantissa != 0 {
				return LivePrimitive(Number(math.Float64frombits(0x7ff8000000000000))), nil
			}
			return LivePrimitive(Number(sign * math.Inf(1))), nil
		}
		if exponent != 0 {
			mantissa += math.Exp2(52)
		} else {
			exponent++
		}
		return LivePrimitive(Number(sign * mantissa * math.Exp2(float64(exponent-1075)))), nil
	case float64(k.Tags.True):
		return LivePrimitive(Bool(true)), nil
	case float64(k.Tags.False):
		return LivePrimitive(Bool(false)), nil
	case float64(k.Tags.Null):
		return LivePrimitive(Null()), nil
	case float64(k.Tags.Undefined):
		return LivePrimitive(Undefined()), nil
	default:
		return k.register(frame, int64(bits>>5))
	}
}
func liveSliceBound(n float64, length int) int {
	if math.IsNaN(n) {
		return 0
	}
	n = math.Trunc(n)
	if n < 0 {
		n += float64(length)
		if n < 0 {
			return 0
		}
	}
	if n > float64(length) {
		return length
	}
	return int(n)
}

func (k *LiveKernel) Run(state *LiveControlState) error {
	if state == nil || state.Frame == nil {
		return fmt.Errorf("kernel has no active state")
	}
	if k.depth == 0 {
		k.steps = 0
	}
	k.depth++
	k.handlers = append(k.handlers, "")
	level := len(k.handlers) - 1
	defer func() { k.depth--; k.handlers = k.handlers[:level] }()
	h := k.host
	if h.Closures != nil {
		runtime := *h.Closures
		runtime.Run = k.Run
		h.Closures = &runtime
	}
	// The operand readers are set ONCE per Run call rather than once per step,
	// and read the current step through `cur`, a per-Run local they close over.
	// This was four closure allocations every step (917k steps a solve); the
	// per-step cost is now one step struct. `cur` is per Run invocation, so a
	// nested native VM call (its own Run, own h, own cur) never clobbers it.
	var cur *LiveKernelStep
	var ring []LiveKernelStep
	if k.ReuseSteps {
		for len(k.stepRings) <= level {
			k.stepRings = append(k.stepRings, nil)
			k.stepNext = append(k.stepNext, 0)
		}
		if k.stepRings[level] == nil {
			k.stepRings[level] = make([]LiveKernelStep, liveStepRing)
		}
		ring = k.stepRings[level]
	}
	finish := func() {
		cur.FrameAfter = state.Frame
		if state.Frame != nil {
			cur.NextPC = state.Frame.PC
		}
	}
	h.Scope = func() (*LiveScope, error) {
		if state.Frame == nil {
			return nil, fmt.Errorf("scope reader has no frame")
		}
		return state.Frame.Scope, nil
	}
	h.Read = func(kind string) (LiveValue, error) {
		frame := state.Frame
		pc := frame.PC
		value, err := k.read(state, kind)
		if !k.SkipOperandReads {
			cur.Reads = append(cur.Reads, LiveKernelRead{Kind: kind, PC: pc, End: frame.PC, Value: value, Error: err})
		}
		return value, err
	}
	h.Store = func(value LiveValue) error {
		frame := state.Frame
		pc := frame.PC
		word, err := k.advance(frame)
		if err == nil {
			err = k.SetRegister(frame, int64(int32(toUint32(toNumber(word.Primitive))))>>5, value)
		}
		if !k.SkipOperandReads {
			cur.Reads = append(cur.Reads, LiveKernelRead{Kind: "destination", PC: pc, End: frame.PC, Value: value, Error: err})
		}
		return err
	}
	for {
		if state.Frame == nil {
			return fmt.Errorf("kernel lost active register array")
		}
		if k.Limit != 0 && k.steps >= k.Limit {
			return fmt.Errorf("kernel instruction limit exceeded")
		}
		if k.TotalLimit != 0 && k.total >= k.TotalLimit {
			return fmt.Errorf("kernel total instruction limit exceeded")
		}
		k.steps++
		k.total++
		var step *LiveKernelStep
		if ring != nil && k.SkipOperandReads {
			slot := k.stepNext[level]
			k.stepNext[level] = (slot + 1) % liveStepRing
			step = &ring[slot]
			*step = LiveKernelStep{PC: state.Frame.PC, Frame: state.Frame}
		} else {
			step = &LiveKernelStep{PC: state.Frame.PC, Frame: state.Frame, Reads: []LiveKernelRead{}}
		}
		cur = step
		if k.Observe != nil {
			k.Observe(step)
		}
		opcode, err := k.advance(state.Frame)
		step.Opcode = opcode
		if err != nil {
			step.LookupError = err
			finish()
			return err
		}
		// Original m() resolves u[t[R[0]++]] BEFORE entering its catch.
		target, err := k.dispatch.Get(opcode)
		if err != nil {
			step.LookupError = err
			finish()
			return err
		}
		if handler, ok := target.Object.(*LiveDispatchHandler); ok {
			// The compiled handler, which is what every ordinary opcode
			// resolves to: a pointer compare instead of two interface
			// assertions per step.
			step.Source = handler.FunctionSource()
			k.handlers[level] = step.Source
			step.Halt, err = handler.Plan.Execute(h, state, k.environment)
		} else if source, ok := target.Object.(interface{ FunctionSource() string }); ok {
			step.Source = source.FunctionSource()
			k.handlers[level] = step.Source
			if handler, ok := target.Object.(interface {
				Execute(LiveHandlerIO, *LiveControlState, [4]LiveValue) (bool, error)
			}); ok {
				step.Halt, err = handler.Execute(h, state, k.environment)
			} else if !liveIsCallable(target) {
				err = k.coercion().typeError("dispatch result is not callable")
			} else {
				err = fmt.Errorf("custom callable dispatch requires generic frame/reader argument mirrors")
			}
		} else if handler, ok := target.Object.(interface {
			Execute(LiveHandlerIO, *LiveControlState, [4]LiveValue) (bool, error)
		}); ok {
			step.Halt, err = handler.Execute(h, state, k.environment)
		} else if !liveIsCallable(target) {
			err = k.coercion().typeError("dispatch result is not callable")
		} else {
			err = fmt.Errorf("custom callable dispatch requires generic frame/reader argument mirrors")
		}
		step.Error = err
		finish()
		if err != nil {
			var thrown *LiveThrown
			if !errors.As(err, &thrown) {
				return err
			}
			if err = state.Throw(thrown.Value); err != nil {
				return err
			}
		} else if step.Halt {
			return nil
		}
	}
}

// LiveOperandTags names the per-build operand tag words that the original U
// reader compares against its g array. The meanings were probed by running the
// ORIGINAL readers, not inferred from tag order: the same word means different
// things across builds (20 is null in 522 and false in 904), so a kernel that
// assumes one build silently mis-decodes the other.
type LiveOperandTags struct {
	String, Double, True, False, Null, Undefined int64
}

// Build j-1.2.522: g=[14,2,44,8,20,26].
func Live522OperandTags() LiveOperandTags {
	return LiveOperandTags{String: 14, Double: 26, True: 2, False: 8, Null: 20, Undefined: 44}
}

// Build j-1.2.904: g=[38,40,20,44,6,22]; probed as null, double, false,
// undefined, string, true (evidence/2026-10-19/ips904/u-tags-node.json).
func Live904OperandTags() LiveOperandTags {
	return LiveOperandTags{String: 6, Double: 40, True: 22, False: 20, Null: 38, Undefined: 44}
}

// TotalSteps is every step run across all top-level runs of this kernel.
func (k *LiveKernel) TotalSteps() uint64 { return k.total }

// ActiveHandlers returns the handler source running at each nesting level,
// outermost first.
func (k *LiveKernel) ActiveHandlers() []string { return append([]string(nil), k.handlers...) }

// General registers. Indices 4..67 live in a slice with a presence mask: a
// frame is created per VM call and a Go map per frame was the cost (16 MB of
// allocation a solve, plus hashing on every read). Anything else falls back
// to the map, so behaviour is the same for every index.
const liveFastRegisters = 64

func (f *LiveControlFrame) registerValue(index int64) (LiveValue, bool) {
	if slot := index - 4; slot >= 0 && slot < liveFastRegisters {
		if f.fastMask&(1<<uint(slot)) != 0 {
			return f.fast[slot], true
		}
		return LiveValue{}, false
	}
	value, ok := f.registers[index]
	return value, ok
}

func (f *LiveControlFrame) setRegister(index int64, value LiveValue) {
	if slot := index - 4; slot >= 0 && slot < liveFastRegisters {
		if int(slot) >= len(f.fast) {
			size := 8
			for size <= int(slot) {
				size *= 2
			}
			grown := make([]LiveValue, size)
			copy(grown, f.fast)
			f.fast = grown
		}
		f.fast[slot] = value
		f.fastMask |= 1 << uint(slot)
		return
	}
	if f.registers == nil {
		f.registers = map[int64]LiveValue{}
	}
	f.registers[index] = value
}

// registerIndices lists every general register that has been written.
func (f *LiveControlFrame) registerIndices() []int64 {
	out := make([]int64, 0, len(f.registers)+8)
	for slot := 0; slot < len(f.fast); slot++ {
		if f.fastMask&(1<<uint(slot)) != 0 {
			out = append(out, int64(slot)+4)
		}
	}
	for i := range f.registers {
		out = append(out, i)
	}
	return out
}
