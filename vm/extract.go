package vm

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
)

var encodedPattern = regexp.MustCompile(`var H="([^"\r\n]+)"`)
var alphabetPattern = regexp.MustCompile(`var t=A\(H,"([^"\r\n]+)",(\d+)\)`)

type Extraction struct {
	Program       Program `json:"program"`
	OriginalWords int     `json:"original_words"`
	StringOffset  int     `json:"string_offset"`
	RemovedWords  int     `json:"removed_words"`
	BootstrapWord int64   `json:"bootstrap_word"`
}

// ExtractScript ports A(), the bootstrap offset calculation, and the affine
// string decoder from p.js. It reads the source as data and never executes it.
func ExtractScript(source string) (*Extraction, error) {
	encoded := encodedPattern.FindStringSubmatch(source)
	alphabet := alphabetPattern.FindStringSubmatch(source)
	if encoded == nil || alphabet == nil {
		return nil, fmt.Errorf("unsupported p.js encoding/bootstrap syntax")
	}
	base, err := strconv.Atoi(alphabet[2])
	if err != nil {
		return nil, err
	}
	chars := []byte(alphabet[1])
	radix := len(chars) - base
	if base <= 0 || radix <= 1 {
		return nil, fmt.Errorf("invalid VM alphabet")
	}
	digits := map[byte]int{}
	for j, c := range chars {
		if _, exists := digits[c]; exists {
			return nil, fmt.Errorf("duplicate alphabet character")
		}
		digits[c] = j
	}
	ints := []int64{}
	for p := 0; p < len(encoded[1]); {
		var value uint64
		factor := uint64(1)
		for {
			if p >= len(encoded[1]) {
				return nil, fmt.Errorf("truncated encoded VM word")
			}
			digit, ok := digits[encoded[1][p]]
			p++
			if !ok {
				return nil, fmt.Errorf("unknown encoded character at %d", p-1)
			}
			d := digit
			if digit >= base {
				d = digit%base + base
			}
			if factor > 1<<53 || uint64(d) > ((1<<53)-value)/factor {
				return nil, fmt.Errorf("VM word exceeds exact JavaScript integer range")
			}
			value += factor * uint64(d)
			if digit < base {
				ints = append(ints, int64(int32(uint32(value))))
				break
			}
			factor *= uint64(radix)
		}
	}
	if len(ints) < 3 || len(ints) > math.MaxInt32-4 {
		return nil, fmt.Errorf("invalid VM word count")
	}
	last := ints[len(ints)-1]
	// L contains 28 lowercase letters, so L.indexOf(".") == -1.
	// p = originalLength + ("" + true).length == originalLength + 4.
	offset := int(int32(last) ^ int32(len(ints)+4))
	if offset < 0 || offset+1 >= len(ints) || ints[offset] != 30 {
		return nil, fmt.Errorf("invalid bootstrap string-table offset %d", offset)
	}
	length := int(ints[offset+1])
	end := offset + 2 + length
	if length < 0 || end > len(ints)-1 {
		return nil, fmt.Errorf("invalid bootstrap string-table length")
	}
	units := make([]uint16, length)
	for j, v := range ints[offset+2 : end] {
		units[j] = uint16((uint32(v) & 0xffffffc0) | (uint32(v) * 41 & 63))
	}
	table := UTF16String(units)
	program := append(append([]int64{}, ints[:offset]...), ints[end:]...)
	return &Extraction{Program: Program{Ints: program, StringTable: &table}, OriginalWords: len(ints), StringOffset: offset, RemovedWords: length + 2, BootstrapWord: last}, nil
}
