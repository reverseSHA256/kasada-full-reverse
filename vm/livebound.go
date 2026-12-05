package vm

import (
	"fmt"
	"math"
)

// LiveBoundFunction retains target/receiver/argument identities in internal
// slots. Its ordinary own properties do not redirect call/construct behavior.
// Explicit Reflect.construct newTarget and generic Proxy function internals
// remain separate host requirements; ordinary construction forwards the target.
type LiveBoundFunction struct {
	*LiveOrdinaryObject
	target, receiver LiveValue
	args             []LiveValue
	limit            int
}

func (f *LiveBoundFunction) IsCallable() bool       { return true }
func (f *LiveBoundFunction) IsConstructor() bool    { return liveIsConstructor(f.target) }
func (f *LiveBoundFunction) BoundTarget() LiveValue { return f.target }
func (f *LiveBoundFunction) FunctionSource() string { return "function () { [native code] }" }
func (f *LiveBoundFunction) arguments(args []LiveValue) ([]LiveValue, error) {
	if len(f.args) > liveArgumentLimit(f.limit)-len(args) {
		return nil, fmt.Errorf("bound call exceeds configured argument limit")
	}
	result := append([]LiveValue{}, f.args...)
	return append(result, args...), nil
}
func (f *LiveBoundFunction) Call(_ LiveValue, args []LiveValue) (LiveValue, error) {
	values, err := f.arguments(args)
	if err != nil {
		return LiveValue{}, err
	}
	return liveInvoke(f.target, f.receiver, values)
}
func (f *LiveBoundFunction) Construct(args []LiveValue) (LiveValue, error) {
	return f.ConstructWithNewTarget(args, LiveValue{Object: f})
}

func (f *LiveBoundFunction) ConstructWithNewTarget(args []LiveValue, newTarget LiveValue) (LiveValue, error) {
	if !f.IsConstructor() {
		return LiveValue{}, f.Coercion.typeError("bound target is not a constructor")
	}
	values, err := f.arguments(args)
	if err != nil {
		return LiveValue{}, err
	}
	// BoundFunctionExoticObject [[Construct]] substitutes its target when the
	// bound function itself is the incoming newTarget.
	if newTarget.Object == f {
		newTarget = f.target
	}
	return liveConstruct(f.target, values, newTarget)
}

func (r *LiveCoreRealm) functionBind(target LiveValue, args []LiveValue) (LiveValue, error) {
	if !liveIsCallable(target) {
		// V8.s exact wording, observed in Node for every non-callable receiver
		// (vm/testdata/liveerrorwording-original.json). The live trace
		// compares thrown values, so the message is part of the behaviour.
		return LiveValue{}, r.Coercion.typeError("Bind must be called on a function")
	}
	prototype, ok := target.Object.(LivePrototypeObject)
	if !ok {
		return LiveValue{}, fmt.Errorf("bind target lacks internal prototype host")
	}
	proto, err := prototype.GetPrototypeOf()
	if err != nil {
		return LiveValue{}, err
	}
	o, err := NewLiveOrdinaryObject(proto, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	bound := &LiveBoundFunction{LiveOrdinaryObject: o, target: target, receiver: liveArgument(args, 0), limit: r.ArgumentLimit}
	o.identity = bound
	if len(args) > 1 {
		bound.args = append([]LiveValue{}, args[1:]...)
	}
	owner, ok := target.Object.(interface {
		OwnProperty(LiveValue) (LiveProperty, bool, error)
	})
	if !ok {
		return LiveValue{}, fmt.Errorf("bind target lacks own descriptor host")
	}
	_, present, err := owner.OwnProperty(LivePrimitive(String("length")))
	if err != nil {
		return LiveValue{}, err
	}
	length := 0.0
	if present {
		value, err := target.Object.Get(LivePrimitive(String("length")))
		if err != nil {
			return LiveValue{}, err
		}
		if value.Object == nil && value.Symbol == nil && value.Primitive.Kind == KindNumber {
			n := value.Primitive.Num
			if !math.IsNaN(n) {
				length = math.Max(math.Trunc(n)-float64(len(bound.args)), 0)
			}
		}
	}
	if _, err = bound.DefineOwnProperty(LivePrimitive(String("length")), LiveProperty{Value: LivePrimitive(Number(length)), Configurable: true}); err != nil {
		return LiveValue{}, err
	}
	name, err := target.Object.Get(LivePrimitive(String("name")))
	if err != nil {
		return LiveValue{}, err
	}
	text := ""
	if name.Object == nil && name.Symbol == nil && name.Primitive.Kind == KindString {
		text = name.Primitive.Str
	}
	if _, err = bound.DefineOwnProperty(LivePrimitive(String("name")), LiveProperty{Value: LivePrimitive(String("bound " + text)), Configurable: true}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: bound}, nil
}

func (r *LiveCoreRealm) installBind() error {
	bind, err := r.NativeFunction("bind", 1, false, r.functionBind)
	if err != nil {
		return err
	}
	return r.define(r.FunctionPrototype, "bind", LiveValue{Object: bind})
}
