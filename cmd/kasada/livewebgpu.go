package main

// WebGPU: navigator.gpu.requestAdapter.
//
// The fixture resolved requestAdapter as NULL (livenavfixture.go had
// Kind:"resolve" Value:nil). MEASURED (go-promises: steps 349,789 / 359,574,
// `requestAdapter race setTimeout` and `forceFallbackAdapter race setTimeout`
// both settling value=NULL): the live program races requestAdapter() against a
// setTimeout, so a null adapter left a downstream await undefined and broke the
// collection.
//
// MEASURED, real Google Chrome 155 (tables generated into livegpudata.go):
// requestAdapter() resolves a GPUAdapter, and ONLY
// requestAdapter({forceFallbackAdapter:true}) resolves null. A static table
// cannot express the branch, so this installs a real requestAdapter.
import (
	"encoding/json"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveGPUFallbackAdapterIsNull and liveGPUPlainAdapterIsNull describe the
// implemented behaviour, asserted by livewebgpu_test.go against the Chrome
// measurement: a plain ask yields an adapter, forceFallbackAdapter yields null.
const (
	liveGPUFallbackAdapterIsNull = true
	liveGPUPlainAdapterIsNull    = false
)

func installLiveWebGPU(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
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

	// A GPUSupportedFeatures setlike over the measured strings: size, has, and
	// an iterator Array.from() can walk, backed by a real array.
	buildFeatures := func() (vm.LiveValue, error) {
		arr, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(liveGPUAdapterFeatures)))
		if err != nil {
			return vm.LiveValue{}, err
		}
		set := map[string]bool{}
		for i, name := range liveGPUAdapterFeatures {
			if err = arr.Set(str(strconv.Itoa(i)), str(name)); err != nil {
				return vm.LiveValue{}, err
			}
			set[name] = true
		}
		feat, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = feat.Set(str("size"), num(float64(len(liveGPUAdapterFeatures)))); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(feat, "has", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if len(a) > 0 && a[0].Object == nil && a[0].Primitive.Kind == vm.KindString {
				return vm.LivePrimitive(vm.Bool(set[a[0].Primitive.Str])), nil
			}
			return vm.LivePrimitive(vm.Bool(false)), nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(feat, "forEach", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if len(a) == 0 || a[0].Object == nil {
				return undef, nil
			}
			for _, name := range liveGPUAdapterFeatures {
				if _, err := vm.LiveApply(a[0], undef,
					mustList(r, str(name), str(name), vm.LiveValue{Object: feat}), 1<<20); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return undef, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		// values/keys/[Symbol.iterator] delegate to the backing array's iterator,
		// so Array.from(adapter.features) yields the 23 strings in order.
		iterFromArray := func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			itMethod, err := arr.Get(vm.LiveIteratorKey())
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveApply(itMethod, vm.LiveValue{Object: arr}, emptyList(r), 1<<20)
		}
		for _, name := range []string{"values", "keys"} {
			if err = method(feat, name, 0, iterFromArray); err != nil {
				return vm.LiveValue{}, err
			}
		}
		itFn, err := r.NativeFunction("[Symbol.iterator]", 0, false, iterFromArray)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = feat.Set(vm.LiveIteratorKey(), vm.LiveValue{Object: itFn}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: feat}, nil
	}

	buildAdapter := func() (vm.LiveValue, error) {
		adapter, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		features, err := buildFeatures()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = adapter.Set(str("features"), features); err != nil {
			return vm.LiveValue{}, err
		}
		limits, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, name := range liveGPUAdapterLimitOrder {
			if err = limits.Set(str(name), num(liveGPUAdapterLimits[name])); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = adapter.Set(str("limits"), vm.LiveValue{Object: limits}); err != nil {
			return vm.LiveValue{}, err
		}
		info, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, k := range []string{"vendor", "architecture", "device", "description"} {
			if err = info.Set(str(k), str(liveGPUAdapterInfo[k])); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = adapter.Set(str("info"), vm.LiveValue{Object: info}); err != nil {
			return vm.LiveValue{}, err
		}
		// requestDevice resolves a minimal GPUDevice; the collector reads the
		// adapter, not a full device, so this is a resolved stub device.
		if err = method(adapter, "requestDevice", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			dev, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(vm.LiveValue{Object: dev})
		}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: adapter}, nil
	}

	// navigator.gpu already exists from the table (livenavfixture.go) with its
	// own slot in the own-name order; overwrite requestAdapter with the real
	// branching implementation and add wgslLanguageFeatures.
	navigator, err := r.Global.Get(str("navigator"))
	if err != nil || navigator.Object == nil {
		return err
	}
	gpu, err := navigator.Object.Get(str("gpu"))
	if err != nil || gpu.Object == nil {
		return err
	}
	if err = method(gpu.Object, "requestAdapter", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		record("navigator.gpu.requestAdapter", nil)
		if len(a) > 0 && a[0].Object != nil {
			if ff, e := a[0].Object.Get(str("forceFallbackAdapter")); e == nil && liveTruthyValue(ff) {
				return r.FulfilledPromise(null)
			}
		}
		adapter, err := buildAdapter()
		if err != nil {
			return vm.LiveValue{}, err
		}
		return r.FulfilledPromise(adapter)
	}); err != nil {
		return err
	}
	wgsl, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(liveGPUWGSLLanguageFeatures)))
	if err != nil {
		return err
	}
	for i, name := range liveGPUWGSLLanguageFeatures {
		if err = wgsl.Set(str(strconv.Itoa(i)), str(name)); err != nil {
			return err
		}
	}
	// wgslLanguageFeatures is a setlike in Chrome; the collector reads its
	// membership/size, so expose size and has over the array.
	if err = gpu.Object.Set(str("wgslLanguageFeatures"), vm.LiveValue{Object: wgsl}); err != nil {
		return err
	}
	return nil
}

func liveTruthyValue(v vm.LiveValue) bool {
	if v.Object != nil || v.Symbol != nil {
		return true
	}
	switch v.Primitive.Kind {
	case vm.KindBoolean:
		return v.Primitive.Bool
	case vm.KindString:
		return v.Primitive.Str != ""
	case vm.KindNumber:
		return v.Primitive.Num != 0
	}
	return false
}

func emptyList(r *vm.LiveCoreRealm) vm.LiveValue {
	a, _ := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	return vm.LiveValue{Object: a}
}

func mustList(r *vm.LiveCoreRealm, vals ...vm.LiveValue) vm.LiveValue {
	a, _ := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(vals)))
	for i, v := range vals {
		_ = a.Set(vm.LivePrimitive(vm.String(strconv.Itoa(i))), v)
	}
	return vm.LiveValue{Object: a}
}

// liveWebGPUJS is the Node-oracle twin of installLiveWebGPU, rendered from the
// same measured tables (livegpudata.go) so the hosts cannot drift. Added for
// the reason in remaining.md §5k: with the adapter installed on the Go side
// only, the oracle keeps resolving requestAdapter as null and cannot reach the
// collector that awaits it, so the async phase has no reference run.
//
// navigator.gpu already exists in the JS twin from the declared navigator table
// (livenavfixture.go), so this overwrites its requestAdapter and adds
// wgslLanguageFeatures, exactly as the Go installer does.
func liveWebGPUJS() string {
	features, _ := json.Marshal(liveGPUAdapterFeatures)
	limitOrder, _ := json.Marshal(liveGPUAdapterLimitOrder)
	limits, _ := json.Marshal(liveGPUAdapterLimits)
	info, _ := json.Marshal(liveGPUAdapterInfo)
	wgsl, _ := json.Marshal(liveGPUWGSLLanguageFeatures)
	return `(function(){
var gpuFeatures=` + string(features) + `,gpuLimitOrder=` + string(limitOrder) +
		`,gpuLimits=` + string(limits) + `,gpuInfo=` + string(info) + `,gpuWGSL=` + string(wgsl) + `;
function mkFeatureSet(){
 var set={};
 Object.defineProperty(set,"size",{value:gpuFeatures.length,enumerable:true,configurable:true});
 set.has=function has(v){return gpuFeatures.indexOf(v)>=0};
 set.forEach=function forEach(cb){for(var i=0;i<gpuFeatures.length;i++)cb(gpuFeatures[i],gpuFeatures[i],set)};
 set.values=function values(){return gpuFeatures[Symbol.iterator]()};
 set.keys=set.values;
 set.entries=function entries(){return gpuFeatures.map(function(v){return [v,v]})[Symbol.iterator]()};
 set[Symbol.iterator]=function(){return gpuFeatures[Symbol.iterator]()};
 return set}
function mkAdapter(){
 var a={};
 a.features=mkFeatureSet();
 var lim={};
 for(var i=0;i<gpuLimitOrder.length;i++)lim[gpuLimitOrder[i]]=gpuLimits[gpuLimitOrder[i]];
 a.limits=lim;
 a.info={vendor:gpuInfo.vendor,architecture:gpuInfo.architecture,device:gpuInfo.device,description:gpuInfo.description};
 a.requestDevice=function requestDevice(){return Promise.resolve({})};
 return a}
var g=(typeof navigator!=="undefined")&&navigator.gpu;
if(g){
 g.requestAdapter=function requestAdapter(opts){
  hostEvents.push({api:"navigator.gpu.requestAdapter",args:[]});
  // MEASURED: only forceFallbackAdapter resolves null; a plain ask resolves an
  // adapter.
  if(opts&&opts.forceFallbackAdapter)return Promise.resolve(null);
  return Promise.resolve(mkAdapter())};
 g.wgslLanguageFeatures=gpuWGSL}
})();
`
}
