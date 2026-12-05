package vm

import (
	"math"
	"strconv"
)

// FoldLiteral simplifies one instruction whose operands are all literals,
// using EvalPure (differentially checked against the original handlers
// through U). Registers and scope slots are never assumed constant across
// instructions.
func FoldLiteral(in Instruction) (string, bool) {
	if in.Dest == nil || len(in.Operands) == 0 {
		return "", false
	}
	args := make([]Value, len(in.Operands))
	for j, op := range in.Operands {
		v, ok := literalValue(op)
		if !ok {
			return "", false
		}
		args[j] = v
	}
	result, ok := EvalPure(in.Opcode, args)
	if !ok {
		return "", false
	}
	return "R" + strconv.FormatInt(*in.Dest, 10) + " = " + result.Source(), true
}

// literalValue recovers a literal from a decoded operand without the image.
// NaN and Infinity doubles carry no Value (JSON), so their Text is used.
func literalValue(op Operand) (Value, bool) {
	switch op.Kind {
	case "integer":
		return Number(float64(op.Value.(int64))), true
	case "number":
		if f, ok := op.Value.(float64); ok {
			return Number(f), true
		}
		switch op.Text {
		case "NaN":
			return Number(liveCanonicalNaN()), true
		case "Infinity":
			return Number(math.Inf(1)), true
		case "-Infinity":
			return Number(math.Inf(-1)), true
		}
	case "string":
		return String(op.Value.(string)), true
	case "boolean":
		return Bool(op.Value.(bool)), true
	case "null":
		return Null(), true
	case "undefined":
		return Undefined(), true
	}
	return Value{}, false
}
