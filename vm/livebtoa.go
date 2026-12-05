package vm

import (
	"encoding/base64"
	"fmt"
)

// InstallNodeBtoa installs Node v24's btoa as observed in
// evidence/2026-10-17/btoa/original/ (goja and QJS have none; Chrome's native
// btoa differs, e.g. it has no prototype and other error text). It is an
// enumerable global with an own prototype; a missing argument throws Node's
// ERR_MISSING_ARGS TypeError; the argument is converted with ToString and its
// Latin-1 units are Base64-encoded. Non-Latin-1 input throws a DOMException
// in Node; that path is an explicit unimplemented boundary.
// liveNodeBtoaSource is Node v24.21.0 btoa.toString() (a JS library function in
// Node; Chrome reports native code). SHA-256 fda67729b55e9fc313c78bce81524f615f2a16dd3d691cffae778192c56120a7.
const liveNodeBtoaSource = "function btoa(input) {\n  // The implementation here has not been performance optimized in any way and\n  // should not be.\n  // Refs: https://github.com/nodejs/node/pull/38433#issuecomment-828426932\n  if (arguments.length === 0) {\n    throw new ERR_MISSING_ARGS('input');\n  }\n  const result = _btoa(`${input}`);\n  if (result === -1) {\n    throw lazyDOMException('Invalid character', 'InvalidCharacterError');\n  }\n  return result;\n}"

// BrowserHostSources makes host functions report native source. Node implements
// btoa in JavaScript, so Function.prototype.toString exposes its body there,
// while a browser reports "[native code]". The 904 program hashes host function
// sources as a tamper check, so the realm has to pick a side explicitly.
func (r *LiveCoreRealm) InstallNodeBtoa() error {
	source := liveNodeBtoaSource
	if r.BrowserHostSources {
		source = "function btoa() { [native code] }"
	}
	f, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "btoa", Length: 1, Constructor: true, Strict: true, Source: source}, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if len(args) == 0 {
			err := r.Coercion.typeError(`The "input" argument must be specified`)
			var th *LiveThrown
			if asLiveThrown(err, &th) {
				if e := r.define(th.Value.Object, "code", LivePrimitive(String("ERR_MISSING_ARGS"))); e != nil {
					return LiveValue{}, e
				}
			}
			return LiveValue{}, err
		}
		s, err := r.Coercion.ToString(args[0])
		if err != nil {
			return LiveValue{}, err
		}
		units := UTF16Units(s)
		bytes := make([]byte, len(units))
		for i, u := range units {
			if u > 0xFF {
				return LiveValue{}, fmt.Errorf("btoa InvalidCharacterError DOMException is not implemented")
			}
			bytes[i] = byte(u)
		}
		return LivePrimitive(String(base64.StdEncoding.EncodeToString(bytes))), nil
	})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(LivePrimitive(String("btoa")), LiveProperty{Value: LiveValue{Object: f}, Writable: true, Enumerable: true, Configurable: true})
	return err
}
