package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

// A same-origin /fp iframe (sso) is NOT blocked by Permissions Policy, a
// cross-site one (twitch, k.twitchcdn.net inside www.twitch.tv) is. The
// program probes three features directly (operands, steps ~220,300-222,000 of
// the sso document; codes from its own table at step ~11,985):
//
//	fullscreen (fs)  document.fullscreenEnabled
//	bluetooth  (bt)  navigator.bluetooth.getAvailability()
//	push       (psh) navigator.serviceWorker.getRegistration() -> pushManager
//
// Real Mac Chrome 157 on sso (config/devices/mac-chrome, row 97, 2026-11-16, NetLog,
// no CDP): {"g":"fs,sa","p":"bt,c,id,mic,not,ps,psh"} — fullscreen granted,
// bluetooth and push prompt. The realm answered the cross-site shape
// everywhere ({"d":"bt,fs",…,"T":"psh"}), which is right for twitch (Edge row
// 336 and phone row 278 are that shape there) and wrong for sso.
//
// push answers because the sso page registers /trust-center/service-worker.js
// with `service-worker-allowed: /` (same NetLog), so getRegistration() in the
// iframe finds it. That is a fact about sso, taken here for any same-origin
// embedding; a same-origin site without a worker would need its own measure.
//
// Set for the Mac, the one device measured same-origin. Phone and Edge were
// measured on twitch only and keep their answers (livemobile.go, liveedge.go).
var liveSameOriginFrameProbes = true

func installLiveSameOriginFrame(r *vm.LiveCoreRealm, documentProto *vm.LiveOrdinaryObject) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	resolving := func(name string, value func() (vm.LiveValue, error)) (vm.LiveValue, error) {
		fn, err := r.NativeFunction(name, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			v, err := value()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(v)
		})
		return vm.LiveValue{Object: fn}, err
	}
	member := func(path ...string) (vm.LiveObject, error) {
		v := vm.LiveValue{Object: r.Global}
		for _, name := range path {
			next, err := r.GetProperty(v, str(name))
			if err != nil || next.Object == nil {
				return nil, err
			}
			v = next
		}
		return v.Object, nil
	}

	getter, err := r.NativeFunction("get fullscreenEnabled", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LivePrimitive(vm.Bool(true)), nil
	})
	if err != nil {
		return err
	}
	if _, err = documentProto.DefineOwnProperty(str("fullscreenEnabled"), vm.LiveProperty{
		Accessor: true, Getter: vm.LiveValue{Object: getter}, Configurable: true}); err != nil {
		return err
	}

	if bluetooth, err := member("navigator", "bluetooth"); err != nil {
		return err
	} else if bluetooth != nil {
		available, err := resolving("getAvailability", func() (vm.LiveValue, error) { return vm.LivePrimitive(vm.Bool(true)), nil })
		if err != nil {
			return err
		}
		if err = bluetooth.Set(str("getAvailability"), available); err != nil {
			return err
		}
	}

	worker, err := member("navigator", "serviceWorker")
	if err != nil || worker == nil {
		return err
	}
	pushManager, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	state, err := resolving("permissionState", func() (vm.LiveValue, error) { return str("prompt"), nil })
	if err != nil {
		return err
	}
	if err = pushManager.Set(str("permissionState"), state); err != nil {
		return err
	}
	registration, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if err = registration.Set(str("pushManager"), vm.LiveValue{Object: pushManager}); err != nil {
		return err
	}
	found, err := resolving("getRegistration", func() (vm.LiveValue, error) { return vm.LiveValue{Object: registration}, nil })
	if err != nil {
		return err
	}
	return worker.Set(str("getRegistration"), found)
}
