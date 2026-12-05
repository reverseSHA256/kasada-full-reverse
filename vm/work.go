package vm

import (
	"context"
	"fmt"
	"math"
	"strconv"
)

// WorkSpec names original closure 9729's input fields. QDW is a score budget
// divided by XQN, not a number of leading zero bits. These rules are specific
// to the observed j-1.2.522 code, not a claim about other builds or ips.js.
type WorkSpec struct {
	EXN      string
	QDW      float64
	XQN      int
	ZSR, YKJ string
}
type WorkResult struct {
	Answers    []uint64 `json:"rlg"`
	Digest     string   `json:"nzv"`
	HashInputs []string `json:"hash_inputs,omitempty"`
}

// DigestScore matches closure 9523: 2^52 / (Number("0x"+hex.slice(0,13))+1).
func DigestScore(hex string) (float64, error) {
	if len(hex) > 13 {
		hex = hex[:13]
	}
	if hex == "" {
		return 0, fmt.Errorf("empty digest prefix")
	}
	n, err := strconv.ParseUint(hex, 16, 52)
	if err != nil {
		return 0, fmt.Errorf("digest prefix: %w", err)
	}
	return 4503599627370496 / (float64(n) + 1), nil
}

// EvaluateWork is an offline implementation of original closure 9729 for
// explicit input data. It performs no HTTP, token retrieval or interception.
// The caller supplies the time difference and full id. A bounded hash budget
// and context cancellation keep reference experiments finite.
func EvaluateWork(ctx context.Context, spec WorkSpec, difference float64, id string, maxHashes uint64) (WorkResult, error) {
	r := WorkResult{Answers: []uint64{}}
	if spec.XQN < 0 || spec.XQN > 1024 || math.IsNaN(spec.QDW) || math.IsInf(spec.QDW, 0) || spec.QDW < 0 || math.IsNaN(difference) || math.IsInf(difference, 0) {
		return r, fmt.Errorf("unsupported work parameters")
	}
	seed := spec.EXN + ", " + FormatNumber(difference) + ", " + id
	if spec.YKJ != "" {
		seed += ", " + spec.YKJ
	}
	if spec.ZSR != "" {
		seed += ", " + spec.ZSR
	}
	var hashes uint64
	hash := func(input string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if hashes >= maxHashes {
			return "", fmt.Errorf("work hash budget exhausted")
		}
		hashes++
		r.HashInputs = append(r.HashInputs, input)
		return SDKHashString(SHA256Algorithm, input)
	}
	var err error
	r.Digest, err = hash(seed)
	if err != nil {
		return r, err
	}
	threshold := spec.QDW / float64(spec.XQN)
	for round := 0; round < spec.XQN; round++ {
		for answer := uint64(1); ; answer++ {
			candidate, err := hash(strconv.FormatUint(answer, 10) + ", " + r.Digest)
			if err != nil {
				return r, err
			}
			score, err := DigestScore(candidate)
			if err != nil {
				return r, err
			}
			if score >= threshold {
				r.Answers = append(r.Answers, answer)
				r.Digest = candidate
				break
			}
			if answer == 1<<53-1 {
				return r, fmt.Errorf("answer exceeds exact JavaScript integer range")
			}
		}
	}
	return r, nil
}
