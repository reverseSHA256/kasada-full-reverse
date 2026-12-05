package vm

import "fmt"

// DecodeLiveData handles the three observed numeric selector branches of the
// snapshot's dispatcher. The first element is the selector; the remaining
// elements are passed to the corresponding branch. It does not reproduce
// JavaScript object/property/coercion effects.
func DecodeLiveData(input []float64) ([]uint16, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("missing data-decoder selector")
	}
	switch input[0] {
	case 0:
		return DecodeLiveDataType0(input[1:]), nil
	case 1:
		return DecodeLiveDataType1(input[1:]), nil
	case 2:
		return DecodeLiveDataType2(input[1:]), nil
	default:
		return nil, fmt.Errorf("unsupported data-decoder selector")
	}
}

// DecodeLiveDataType0 is the numeric-array decoder observed at entry 114455.
// As with type 2, the selector tag is excluded and UTF-16 units are preserved.
func DecodeLiveDataType0(input []float64) []uint16 {
	if len(input) < 2 {
		return []uint16{}
	}
	first, second := input[0], input[1]
	result := make([]uint16, len(input)-2)
	for i := len(result) - 1; i >= 0; i-- {
		word := input[i+2]
		second -= 2259
		second = float64(liveRotate16(second, 7))
		word = float64(liveRotate16(word, 13))
		// Original PCs 114638..114648 read the same numeric slot twice.
		second = float64(toInt32(second) ^ toInt32(second))
		word += float64(^toInt32(first))
		first += word
		word = float64(liveRotate16(word, 13))
		second -= float64(i)
		first--
		word = float64(liveRotate16(word, 14))
		word = float64(liveRotate16(word, 7))
		result[i] = uint16(toInt32(word) & 65535)
	}
	return result
}

// DecodeLiveDataType1 is the numeric value transform observed at entry 114895.
// The original updates two state slots, but neither reaches the emitted word.
// For numeric inputs its output is each data word plus one, modulo 2^16.
func DecodeLiveDataType1(input []float64) []uint16 {
	if len(input) < 2 {
		return []uint16{}
	}
	result := make([]uint16, len(input)-2)
	for i := len(result) - 1; i >= 0; i-- {
		result[i] = uint16(toInt32(input[i+2]+1) & 65535)
	}
	return result
}

// DecodeLiveDataType2 reproduces the numeric-array branch selected by tag 2 in
// the observed ips.js data decoder (dispatcher entry 114396, branch 115255).
// Input excludes the dispatcher tag: two numeric state values precede the
// encoded UTF-16 words. The result preserves code units, including surrogates.
// This API covers numeric arrays only, not JavaScript getters or coercible
// objects. It does not cover the dispatcher's other two branches.
func DecodeLiveDataType2(input []float64) []uint16 {
	if len(input) < 2 {
		return []uint16{}
	}
	first, second := input[0], input[1]
	result := make([]uint16, len(input)-2)
	for i := len(result) - 1; i >= 0; i-- {
		index := float64(i)
		word := input[i+2] - index
		second = float64(liveRotate16(second, 3))
		word += 50401
		second -= index
		second = float64(toInt32(second) ^ toInt32(word))
		second = float64(liveRotate16(second, 2))
		word -= first
		first += index
		word = float64(toInt32(word) ^ toInt32(second))
		second -= 40343
		result[i] = uint16(toInt32(word) & 65535)
	}
	return result
}

func liveRotate16(value float64, shift uint) int32 {
	word := toInt32(value)
	return ((word << shift) | ((word & 65535) >> (16 - shift))) & 65535
}
