package main

import (
	"math"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// The live program writes four test pixels with putImageData and reads them
// back with getImageData; Chrome's row is the premultiplied-alpha round trip
// "13,19,32,40,255,255,0,1,255,128,0,2,102,255,102,5" for the input
// 10,20,30,40, 255,128,64,1, 200,100,50,2, 123,231,89,5 (decrypted real
// /tl body, evidence/2026-10-25/chrome-decrypt row 401). With no ImageData
// constructor and no putImageData that whole collector threw.

// liveCanvasPuts holds pixels written by putImageData per 2D context, already
// passed through the premultiply/unpremultiply round trip.
var liveCanvasPuts = map[vm.LiveObject]map[[2]int][4]byte{}

// liveRoundTripPixel is Chrome's 8-bit premultiplied store and unpremultiplied
// read: p = round(c*a/255), c' = round(p*255/a), alpha unchanged, 0 when a=0.
func liveRoundTripPixel(px [4]byte) [4]byte {
	a := float64(px[3])
	if a == 0 {
		return [4]byte{}
	}
	out := [4]byte{0, 0, 0, px[3]}
	for i := 0; i < 3; i++ {
		p := math.Floor(float64(px[i])*a/255 + 0.5)
		c := math.Floor(p*255/a + 0.5)
		if c > 255 {
			c = 255
		}
		out[i] = byte(c)
	}
	return out
}

// liveImageDataParts reads width, height and the data bytes of an ImageData.
func liveImageDataParts(r *vm.LiveCoreRealm, image vm.LiveValue) (int, int, []byte, error) {
	if image.Object == nil {
		return 0, 0, nil, r.Coercion.TypeError("Failed to execute 'putImageData' on 'CanvasRenderingContext2D': parameter 1 is not of type 'ImageData'.")
	}
	dim := func(name string) (int, error) {
		v, err := image.Object.Get(vm.LivePrimitive(vm.String(name)))
		if err != nil {
			return 0, err
		}
		n, err := r.Coercion.ToNumber(v)
		return int(n), err
	}
	w, err := dim("width")
	if err != nil {
		return 0, 0, nil, err
	}
	h, err := dim("height")
	if err != nil {
		return 0, 0, nil, err
	}
	data, err := image.Object.Get(vm.LivePrimitive(vm.String("data")))
	if err != nil || data.Object == nil {
		return 0, 0, nil, err
	}
	out := make([]byte, w*h*4)
	for i := range out {
		v, err := data.Object.Get(vm.LivePrimitive(vm.String(strconv.Itoa(i))))
		if err != nil {
			return 0, 0, nil, err
		}
		n, _ := r.Coercion.ToNumber(v)
		out[i] = byte(n)
	}
	return w, h, out, nil
}

// installLiveImageData defines window.ImageData: new ImageData(data, sw[, sh])
// or new ImageData(sw, sh), as Chrome accepts them.
func installLiveImageData(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(f float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(f)) }
	prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	constructor, err := r.NativeFunction("ImageData", 2, true,
		func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			record("window.ImageData", nil)
			instance, ok := this.Object.(*vm.LiveOrdinaryObject)
			if !ok {
				return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'ImageData': Please use the 'new' operator, this DOM object constructor cannot be called as a function.")
			}
			arg := func(i int) vm.LiveValue {
				if i < len(args) {
					return args[i]
				}
				return vm.LivePrimitive(vm.Undefined())
			}
			var w, h int
			var data vm.LiveValue
			if first := arg(0); first.Object != nil {
				data = first
				length, err := first.Object.Get(str("length"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				n, _ := r.Coercion.ToNumber(length)
				sw, _ := r.Coercion.ToNumber(arg(1))
				if sw <= 0 || int(n)%4 != 0 {
					return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'ImageData': The source width is zero or not a number.")
				}
				w, h = int(sw), int(n)/4/int(sw)
			} else {
				sw, _ := r.Coercion.ToNumber(arg(0))
				sh, _ := r.Coercion.ToNumber(arg(1))
				w, h = int(sw), int(sh)
				if w <= 0 || h <= 0 {
					return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'ImageData': The source width is zero or not a number.")
				}
				created, err := r.NewUint8ClampedArrayBytes(make([]byte, w*h*4))
				if err != nil {
					return vm.LiveValue{}, err
				}
				data = created
			}
			for _, kv := range []struct {
				k string
				v vm.LiveValue
			}{{"width", num(float64(w))}, {"height", num(float64(h))}, {"data", data}} {
				if err := instance.Set(str(kv.k), kv.v); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return this, nil
		})
	if err != nil {
		return err
	}
	for key, value := range map[string]vm.LiveValue{"prototype": {Object: prototype}} {
		if _, err = constructor.DefineOwnProperty(str(key), vm.LiveProperty{Value: value}); err != nil {
			return err
		}
	}
	if _, err = prototype.DefineOwnProperty(str("constructor"), vm.LiveProperty{
		Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("ImageData"), vm.LiveProperty{
		Value: vm.LiveValue{Object: constructor}, Writable: true, Configurable: true})
	return err
}
