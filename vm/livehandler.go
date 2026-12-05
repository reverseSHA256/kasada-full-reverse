package vm

import (
	"crypto/sha256"
	"fmt"
)

// LiveHandlerPlan composes only source-bound, differentially observed plans.
// The family describes its required host model; successful compilation does
// not imply that arbitrary JS objects or browser APIs have been implemented.
type LiveHandlerPlan struct {
	layout      *LiveVMLayout
	primitive   *LivePrimitivePlan
	effects     *LiveEffectPlan
	control     *LiveControlPlan
	calls       *LiveCallPlan
	closure     *LiveClosurePlan
	enumeration *LiveEnumerationPlan
}

// CompileLiveHandlerWithLayout keeps the original source identity while
// selecting an already established plan through a helper-bound record layout.
// Unsupported operations remain unsupported, even when their fields project.
func CompileLiveHandlerWithLayout(source string, layout *LiveVMLayout) (LiveHandlerPlan, bool) {
	canonical, err := layout.Project(source)
	if err != nil {
		return LiveHandlerPlan{}, false
	}
	plan, ok := CompileLiveHandler(canonical)
	if !ok {
		return LiveHandlerPlan{}, false
	}
	plan.layout = layout
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
	if plan.primitive != nil {
		plan.primitive.SHA256 = sha
	}
	if plan.effects != nil {
		plan.effects.SHA256 = sha
	}
	if plan.control != nil {
		plan.control.SHA256 = sha
	}
	if plan.calls != nil {
		plan.calls.SHA256 = sha
	}
	if plan.enumeration != nil {
		plan.enumeration.SHA256 = sha
	}
	if plan.closure != nil {
		plan.closure.SHA256 = sha
		plan.closure.wrapperSource, err = layout.OriginalSource(liveClosureWrapperSource)
		if err != nil {
			return LiveHandlerPlan{}, false
		}
	}
	return plan, true
}

func CompileLiveHandler(source string) (LiveHandlerPlan, bool) {
	if p, ok := CompileLivePrimitive(source); ok {
		return LiveHandlerPlan{primitive: &p}, true
	}
	if p, ok := CompileLiveEffects(source); ok {
		return LiveHandlerPlan{effects: &p}, true
	}
	if p, ok := CompileLiveControl(source); ok {
		return LiveHandlerPlan{control: &p}, true
	}
	if p, ok := CompileLiveCalls(source); ok {
		return LiveHandlerPlan{calls: &p}, true
	}
	if p, ok := CompileLiveClosure(source); ok {
		return LiveHandlerPlan{closure: &p}, true
	}
	if p, ok := CompileLiveEnumeration(source); ok {
		return LiveHandlerPlan{enumeration: &p}, true
	}
	return LiveHandlerPlan{}, false
}

func (p LiveHandlerPlan) Family() string {
	if p.primitive != nil {
		return "primitive"
	}
	if p.effects != nil {
		return "effects-with-host"
	}
	if p.control != nil {
		return "control-plain-frames"
	}
	if p.calls != nil {
		return "calls-with-host"
	}
	if p.closure != nil {
		return "closures-with-host"
	}
	if p.enumeration != nil {
		return "enumeration-with-host"
	}
	return "unsupported"
}

func (p LiveHandlerPlan) Execute(h LiveHandlerIO, state *LiveControlState, environment [4]LiveValue) (halt bool, err error) {
	if p.layout != nil && state != nil {
		state.Layout = p.layout
	}
	if p.primitive != nil {
		return false, p.primitive.Execute(h)
	}
	if p.effects != nil {
		return false, p.effects.Execute(h)
	}
	if p.control != nil {
		return p.control.Execute(state, h, environment)
	}
	if p.calls != nil {
		return false, p.calls.Execute(h, state, environment)
	}
	if p.closure != nil {
		return false, p.closure.Execute(h, state, environment)
	}
	if p.enumeration != nil {
		return false, p.enumeration.Execute(h)
	}
	return false, fmt.Errorf("unsupported live handler plan")
}
