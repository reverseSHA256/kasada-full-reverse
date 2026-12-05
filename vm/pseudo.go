package vm

import (
	"fmt"
	"strings"
)

// Pseudo renders explicit VM effects; it does not execute or remove branches.
func Pseudo(in Instruction) string {
	a := make([]string, len(in.Operands))
	for j, op := range in.Operands {
		a[j] = op.Text
	}
	arg := func(j int) string {
		if j < len(a) {
			return a[j]
		}
		return "?"
	}
	binary := map[int]string{2: "/", 3: "^", 7: "!=", 8: "in", 9: "|", 12: "<", 13: ">", 15: "<", 17: "/", 21: "-", 22: "*", 23: "!==", 24: "!==", 25: "%", 26: "^", 27: "+", 30: "===", 31: "!=", 32: "&", 33: "*", 38: "|", 40: "|", 41: "+", 43: "+", 44: ">=", 46: "in", 47: ">>>", 50: "%", 53: "<<", 57: ">", 58: "+", 60: "/", 61: "-", 63: "-", 64: "==", 68: "instanceof", 73: "===", 75: "<<", 76: "&", 77: ">=", 78: "<=", 79: "==", 82: "!==", 84: "==="}
	expr := ""
	if op, ok := binary[in.Opcode]; ok {
		expr = "(" + arg(0) + " " + op + " " + arg(1) + ")"
	} else {
		switch in.Opcode {
		case 0:
			expr = arg(0) + "[" + arg(1) + "]"
		case 1:
			expr = "frame.finally_pc = " + arg(0)
		case 4:
			expr = "frame.catch_pc = " + arg(0)
		case 5:
			expr = "scope[" + arg(0) + "] = callee"
		case 6, 29, 66, 69:
			expr = arg(0) + "(" + strings.Join(a[1:], ", ") + ")"
		case 10:
			expr = "scope[" + arg(0) + "] = undefined"
		case 11:
			expr = "new Array(" + arg(0) + ")"
		case 16:
			expr = "typeof " + arg(0)
		case 19:
			expr = "scope[" + arg(0) + "] = " + arg(1)
		case 20:
			expr = "{}"
		case 28:
			expr = "scope_chain.set(" + strings.Join(a, ", ") + ")"
		case 35:
			expr = "~" + arg(0)
		case 14:
			expr = "try_state.restore(scope[" + arg(0) + "]) // only if no pending return/jump/exception"
		case 18:
			expr = "end_finally(scope[" + arg(0) + "]) // rethrow pending, else resume parked return, else rethrow parked exception"
		case 34:
			expr = "scope[" + arg(0) + "] = try_state.save()"
		case 36:
			expr = "Promise"
		case 42:
			expr = "scope[" + arg(0) + "] = take_exception()"
		case 37:
			expr = arg(0) + "[" + arg(1) + "] = " + arg(2)
		case 39:
			expr = "window[" + arg(0) + "]"
		case 45:
			expr = "delete " + arg(0) + "[" + arg(1) + "]"
		case 48:
			expr = "!" + arg(0)
		case 49:
			expr = "[]"
		case 51:
			expr = "Reflect.construct(" + strings.Join(a, ", ") + ")"
		case 52:
			expr = arg(0)
		case 54:
			expr = "+" + arg(0)
		case 55:
			expr = "vm_call(this=" + arg(0) + ", fn=" + arg(1) + ", args=" + arg(2) + ") // writes R2 or switches frame"
		case 56:
			expr = "scope_chain.get(" + arg(0) + ")"
		case 59:
			expr = "closure(entry=" + arg(0) + ", name=" + arg(1) + ", length=" + arg(2) + ")"
		case 62:
			expr = "new RegExp(" + strings.Join(a, ", ") + ")"
		case 65:
			expr = "vm_return(" + arg(0) + ")"
		case 67:
			expr = "vm_return(undefined)"
		case 70:
			expr = "exception && exception.Z"
		case 71:
			expr = "regeneratorRuntime"
		case 72:
			expr = "halt"
		case 74:
			expr = "goto " + arg(0)
		case 80:
			expr = "exception = undefined"
		case 81:
			expr = "this"
		case 83:
			expr = "if (" + arg(0) + ") goto " + arg(1)
		case 85:
			expr = "vm_throw(" + arg(0) + ")"
		case 86:
			expr = "if (!(" + arg(0) + ")) goto " + arg(1)
		default:
			expr = in.Name + "(" + strings.Join(a, ", ") + ") // see handler source"
		}
	}
	if in.Dest != nil {
		return fmt.Sprintf("R%d = %s", *in.Dest, expr)
	}
	return expr
}
