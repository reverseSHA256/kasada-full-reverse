package main

// AbortController / AbortSignal.
//
// Both were existence-only stubs that THREW when invoked
// ("declared existence-only global AbortController was invoked"). A fingerprint
// collector constructs an AbortController (observed on the requestAdapter /
// fetch-timeout path) and reads its .signal, so the stub broke that collector.
//
// MEASURED, real Chrome 155: `new AbortController()` yields {signal, abort},
// signal is an AbortSignal {aborted:false, reason:undefined, onabort:null} with
// throwIfAborted() and the EventTarget methods; abort(reason) flips aborted to
// true and stores the reason. A fresh signal before any abort reports
// aborted=false, which is what a collector probing it reads.
import "github.com/reverseSHA256/kasada-full-reverse/vm"

func installLiveAbortController(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	null := vm.LivePrimitive(vm.Null())
	object := func() (vm.LiveObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	method := func(target vm.LiveObject, name string, length float64,
		body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) error {
		fn, err := r.NativeFunction(name, length, false, body)
		if err != nil {
			return err
		}
		return target.Set(str(name), vm.LiveValue{Object: fn})
	}
	newSignal := func() (vm.LiveObject, error) {
		sig, err := object()
		if err != nil {
			return nil, err
		}
		if err = sig.Set(str("aborted"), vm.LivePrimitive(vm.Bool(false))); err != nil {
			return nil, err
		}
		if err = sig.Set(str("reason"), undef); err != nil {
			return nil, err
		}
		if err = sig.Set(str("onabort"), null); err != nil {
			return nil, err
		}
		if err = method(sig, "throwIfAborted", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return undef, nil
		}); err != nil {
			return nil, err
		}
		for _, name := range []string{"addEventListener", "removeEventListener", "dispatchEvent"} {
			if err = method(sig, name, 2, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return undef, nil
			}); err != nil {
				return nil, err
			}
		}
		return sig, nil
	}

	controller, err := r.NativeFunction("AbortController", 0, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("window.AbortController", nil)
			ctl, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			sig, err := newSignal()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = ctl.Set(str("signal"), vm.LiveValue{Object: sig}); err != nil {
				return vm.LiveValue{}, err
			}
			if err = method(ctl, "abort", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				record("abortController.abort", nil)
				if err := sig.Set(str("aborted"), vm.LivePrimitive(vm.Bool(true))); err != nil {
					return vm.LiveValue{}, err
				}
				reason := undef
				if len(args) > 0 {
					reason = args[0]
				}
				if err := sig.Set(str("reason"), reason); err != nil {
					return vm.LiveValue{}, err
				}
				return undef, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: ctl}, nil
		})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("AbortController"),
		vm.LiveProperty{Value: vm.LiveValue{Object: controller}, Writable: true, Configurable: true}); err != nil {
		return err
	}

	// AbortSignal: a constructor whose statics the program may read
	// (AbortSignal.abort(), .timeout(), .any()). Chrome exposes it; construction
	// via `new AbortSignal()` throws a TypeError in Chrome ("Illegal
	// constructor"), but the collectors use the statics, so those are provided.
	signalCtor, err := r.NativeFunction("AbortSignal", 0, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
		})
	if err != nil {
		return err
	}
	if err = method(signalCtor, "abort", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		sig, err := newSignal()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = sig.Set(str("aborted"), vm.LivePrimitive(vm.Bool(true))); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: sig}, nil
	}); err != nil {
		return err
	}
	if err = method(signalCtor, "timeout", 1, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		sig, err := newSignal()
		if err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: sig}, nil
	}); err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("AbortSignal"),
		vm.LiveProperty{Value: vm.LiveValue{Object: signalCtor}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	return nil
}

// liveAbortControllerJS is the Node-oracle twin of installLiveAbortController,
// written for the same reason as liveAIAPIsJS: the Go installer alone leaves the
// oracle running a realm where AbortController is an existence-only stub that
// throws when constructed, so the async differential can never reach the
// collector that builds one (remaining.md §5k).
//
// Same measured shape: {signal, abort}, signal {aborted:false, reason:undefined,
// onabort:null} with throwIfAborted and the EventTarget methods, and
// AbortSignal exposing the statics while direct construction throws.
func liveAbortControllerJS() string {
	return `(function(){
function mkSignal(){
 var s={};
 Object.defineProperty(s,"aborted",{value:false,writable:true,enumerable:true,configurable:true});
 Object.defineProperty(s,"reason",{value:undefined,writable:true,enumerable:true,configurable:true});
 Object.defineProperty(s,"onabort",{value:null,writable:true,enumerable:true,configurable:true});
 s.throwIfAborted=function throwIfAborted(){};
 s.addEventListener=function addEventListener(){};
 s.removeEventListener=function removeEventListener(){};
 s.dispatchEvent=function dispatchEvent(){};
 return s}
function AbortController(){
 hostEvents.push({api:"window.AbortController",args:[]});
 var sig=mkSignal(),self=this;
 self.signal=sig;
 self.abort=function abort(reason){
  hostEvents.push({api:"abortController.abort",args:[]});
  sig.aborted=true;sig.reason=reason}}
Object.defineProperty(globalThis,"AbortController",{value:AbortController,writable:true,configurable:true});
function AbortSignal(){throw new TypeError("Illegal constructor")}
AbortSignal.abort=function abort(){var s=mkSignal();s.aborted=true;return s};
AbortSignal.timeout=function timeout(){return mkSignal()};
Object.defineProperty(globalThis,"AbortSignal",{value:AbortSignal,writable:true,configurable:true});
})();
`
}
