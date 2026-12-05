package main

// OfflineAudioContext.startRendering that actually completes. The declared
// fixture resolved null and never fired oncomplete, so the program's audio
// fingerprint collector hit its 3,000 ms timeout: decrypted real body row
// 228 is Chrome's ["124.0434748024636", 2.7] where ours was [1, "", 3000.01],
// and the timeout also inflated the total-time row 369 (Chrome 197 ms, ours
// 3,127 ms). This renders an AudioBuffer of the requested shape; its samples
// are liveOfflineAudioSamples (zero unless filled), so what the program then
// reads from them is observable in the trace.

import (
	"math"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveMeasuredAudioFingerprint is this machine's Chrome 155 value of the
// program's audio probe: sum of |sample| over getChannelData(0)[4500:5000) of
// a 44,100-frame OfflineAudioContext render (triangle oscillator into a
// DynamicsCompressor). Read from two decrypted real /tl bodies (2026-10-25,
// 2026-10-26; identical), row 228.
var liveMeasuredAudioFingerprint = 124.0434748024636

// liveOfflineAudioSamples fills channel 0. The window [4500, 5000) carries
// float32 samples whose float64 running sum of magnitudes equals the measured
// value exactly (greedy float32 split of the remainder); everything else is 0.
// This reproduces the measured reduction, not Chrome's waveform.
var liveOfflineAudioSamples = func(length int) []float64 {
	samples := make([]float64, length)
	if length < 5000 {
		return samples
	}
	remainder := liveMeasuredAudioFingerprint
	for i := 4500; i < 4516 && remainder != 0; i++ {
		// Never overshoot: the program sums MAGNITUDES, so a negative
		// correction would be added, not subtracted.
		part := float64(float32(remainder))
		if part > remainder {
			part = float64(math.Nextafter32(float32(remainder), 0))
		}
		samples[i] = part
		remainder -= part
	}
	return samples
}

func installLiveOfflineAudio(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(f float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(f)) }
	original, err := r.Global.Get(str("OfflineAudioContext"))
	if err != nil || original.Object == nil {
		return err
	}
	float32Ctor, err := r.Global.Get(str("Float32Array"))
	if err != nil || float32Ctor.Object == nil {
		return err
	}
	ctor, err := r.NativeFunction("OfflineAudioContext", 3, true, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		instance, err := original.Object.(vm.LiveCallable).Call(vm.LivePrimitive(vm.Undefined()), args)
		if err != nil || instance.Object == nil {
			return instance, err
		}
		channels, length, rate := 1.0, 0.0, 44100.0
		read := func(v vm.LiveValue) float64 { n, _ := r.Coercion.ToNumber(v); return n }
		if len(args) >= 3 {
			channels, length, rate = read(args[0]), read(args[1]), read(args[2])
		} else if len(args) == 1 && args[0].Object != nil {
			if v, _ := args[0].Object.Get(str("numberOfChannels")); v.Object == nil && v.Primitive.Kind == vm.KindNumber {
				channels = v.Primitive.Num
			}
			length = read(func() vm.LiveValue { v, _ := args[0].Object.Get(str("length")); return v }())
			if v, _ := args[0].Object.Get(str("sampleRate")); v.Primitive.Kind == vm.KindNumber {
				rate = v.Primitive.Num
			}
		}
		if err = instance.Object.Set(str("length"), num(length)); err != nil {
			return vm.LiveValue{}, err
		}
		_ = instance.Object.Set(str("sampleRate"), num(rate))
		start, err := r.NativeFunction("startRendering", 0, false, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			record("OfflineAudioContext.startRendering.rendered", []vm.LiveValue{num(channels), num(length), num(rate)})
			buffer, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			data := []vm.LiveValue{}
			for c := 0; c < int(channels); c++ {
				arr, err := liveConstruct(r, float32Ctor, []vm.LiveValue{num(length)})
				if err != nil {
					return vm.LiveValue{}, err
				}
				if c == 0 && liveOfflineAudioSamples != nil {
					for i, s := range liveOfflineAudioSamples(int(length)) {
						if s != 0 {
							_ = arr.Object.Set(vm.LivePrimitive(vm.String(strconv.Itoa(i))), num(s))
						}
					}
				}
				data = append(data, arr)
			}
			getChannelData, err := r.NativeFunction("getChannelData", 1, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				c := 0
				if len(a) > 0 {
					c = int(read(a[0]))
				}
				record("AudioBuffer.getChannelData", []vm.LiveValue{num(float64(c))})
				if c < 0 || c >= len(data) {
					return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'getChannelData' on 'AudioBuffer': channel index (" + strconv.Itoa(c) + ") exceeds number of channels (" + strconv.Itoa(len(data)) + ")")
				}
				return data[c], nil
			})
			if err != nil {
				return vm.LiveValue{}, err
			}
			for _, kv := range []struct {
				k string
				v vm.LiveValue
			}{{"length", num(length)}, {"sampleRate", num(rate)}, {"numberOfChannels", num(channels)},
				{"duration", num(length / rate)}, {"getChannelData", vm.LiveValue{Object: getChannelData}}} {
				if err = buffer.Set(str(kv.k), kv.v); err != nil {
					return vm.LiveValue{}, err
				}
			}
			// oncomplete as a host task after rendering, like Chrome's event.
			ctx := this
			fire, err := r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("OfflineAudioContext.oncomplete.fire", nil)
				handler, err := ctx.Object.Get(str("oncomplete"))
				if err != nil || handler.Object == nil {
					return vm.LivePrimitive(vm.Undefined()), err
				}
				callable, ok := handler.Object.(vm.LiveCallable)
				if !ok {
					return vm.LivePrimitive(vm.Undefined()), nil
				}
				event, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
				if err != nil {
					return vm.LiveValue{}, err
				}
				_ = event.Set(str("type"), str("complete"))
				_ = event.Set(str("renderedBuffer"), vm.LiveValue{Object: buffer})
				_ = event.Set(str("target"), ctx)
				return callable.Call(ctx, []vm.LiveValue{{Object: event}})
			})
			if err != nil {
				return vm.LiveValue{}, err
			}
			if timeout, err := liveHostSetTimeout(r); err == nil && timeout.Object != nil {
				if _, err = timeout.Object.(vm.LiveCallable).Call(vm.LivePrimitive(vm.Undefined()), []vm.LiveValue{{Object: fire}, num(0)}); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return r.FulfilledPromise(vm.LiveValue{Object: buffer})
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = instance.Object.Set(str("startRendering"), vm.LiveValue{Object: start}); err != nil {
			return vm.LiveValue{}, err
		}
		return instance, nil
	})
	if err != nil {
		return err
	}
	if proto, err := original.Object.Get(str("prototype")); err == nil && proto.Object != nil {
		_, _ = ctor.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: proto})
	}
	property, _, err := r.Global.OwnProperty(str("OfflineAudioContext"))
	if err != nil {
		return err
	}
	property.Value = vm.LiveValue{Object: ctor}
	_, err = r.Global.DefineOwnProperty(str("OfflineAudioContext"), property)
	return err
}

func liveConstruct(r *vm.LiveCoreRealm, ctor vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
	c, ok := ctor.Object.(interface {
		Construct([]vm.LiveValue) (vm.LiveValue, error)
	})
	if !ok {
		return vm.LiveValue{}, r.Coercion.TypeError("not a constructor")
	}
	return c.Construct(args)
}
