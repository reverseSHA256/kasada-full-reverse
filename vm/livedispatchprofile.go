package vm

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
)

// NewLiveProfileDispatch binds the mutable encrypted pool to a validated
// decoder profile. A build's tag/key/alphabet constants must travel together.
func NewLiveProfileDispatch(source string, extraction *LiveExtraction, runtime LiveDispatchRuntime, profile LiveDecoderProfile) (*LiveDispatch, error) {
	if !profile.matches(source) || extraction == nil || extraction.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) || len(extraction.Handlers) != profile.PoolCount {
		return nil, fmt.Errorf("%s dispatch source/extraction identity mismatch", profile.Build)
	}
	pool, err := liveProfilePool(source, profile)
	if err != nil {
		return nil, err
	}
	proxy := liveProfileProxy.FindStringSubmatch(source)
	tail := source[strings.Index(source, proxy[0]):]
	alphabet, baseText := liveProfilePoolAlphaBase(tail)
	modText := liveProfilePoolMod.FindStringSubmatch(tail)
	if alphabet == nil || baseText == nil || modText == nil {
		return nil, fmt.Errorf("%s pool constants missing", profile.Build)
	}
	base, err := strconv.Atoi(baseText[1])
	if err != nil {
		return nil, err
	}
	mod, err := strconv.Atoi(modText[1])
	if err != nil {
		return nil, err
	}
	mid := extraction.OriginalWords / 2
	if mid < 0 || mid >= len(extraction.Program.Ints) {
		return nil, fmt.Errorf("%s initial dispatch key unavailable", profile.Build)
	}
	dispatch, err := newLiveDispatchPoolProfile(pool.items, LivePrimitive(Number(float64(extraction.Program.Ints[mid]))), runtime, liveDispatchProfile{Alphabet: alphabet[1], Base: base, Mod: mod, ConstKey: float64(profile.ConstKey), Handlers: profile.PoolCount})
	if err != nil {
		return nil, err
	}
	// Historical table profiles use the already observed canonical records.
	// A derived profile is bound anew from this delivery's own helper/pool text.
	if profile.RegisterField != "" {
		dispatch.layout, err = DeriveLiveVMLayout(source, extraction.Handlers)
		if err != nil {
			return nil, err
		}
	}
	return dispatch, nil
}
