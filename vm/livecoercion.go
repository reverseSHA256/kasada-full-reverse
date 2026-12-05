package vm

import "fmt"

// LiveCoercion executes conversion algorithms through actual Go object hosts.
// Error factories create intrinsic realm exceptions, rather than consulting
// mutable global identifiers. Missing support stays a Go error.
type LiveCoercion struct {
	TypeError   func(message string) error
	RangeError  func(message string) error
	SyntaxError func(message string) error
}

func (c LiveCoercion) syntaxError(message string) error {
	if c.SyntaxError != nil {
		if err := c.SyntaxError(message); err != nil {
			return err
		}
	}
	return fmt.Errorf("intrinsic SyntaxError host required: %s", message)
}

func (c LiveCoercion) rangeError(message string) error {
	if c.RangeError != nil {
		if err := c.RangeError(message); err != nil {
			return err
		}
	}
	return fmt.Errorf("intrinsic RangeError host required: %s", message)
}

func (c LiveCoercion) typeError(message string) error {
	if c.TypeError != nil {
		if err := c.TypeError(message); err != nil {
			return err
		}
	}
	return fmt.Errorf("intrinsic TypeError host required: %s", message)
}

type LiveCallableStatus interface{ IsCallable() bool }

func liveIsCallable(value LiveValue) bool {
	if status, ok := value.Object.(LiveCallableStatus); ok {
		return status.IsCallable()
	}
	_, ok := value.Object.(LiveCallable)
	return ok
}

func (c LiveCoercion) ToPrimitive(value LiveValue, hint string) (LiveValue, error) {
	if value.Object == nil {
		return value, nil
	}
	if hint != "default" && hint != "number" && hint != "string" {
		return LiveValue{}, fmt.Errorf("invalid primitive conversion hint")
	}
	method, err := value.Object.Get(LiveToPrimitiveKey())
	if err != nil {
		return LiveValue{}, err
	}
	if !liveNullish(method) {
		if !liveIsCallable(method) {
			return LiveValue{}, c.typeError("@@toPrimitive is not callable")
		}
		result, err := liveInvoke(method, value, []LiveValue{LivePrimitive(String(hint))})
		if err != nil {
			return LiveValue{}, err
		}
		if result.Object != nil {
			return LiveValue{}, c.typeError("@@toPrimitive returned an object")
		}
		return result, nil
	}
	methods := []string{"valueOf", "toString"}
	if hint == "string" {
		methods = []string{"toString", "valueOf"}
	}
	for _, name := range methods {
		method, err := value.Object.Get(LivePrimitive(String(name)))
		if err != nil {
			return LiveValue{}, err
		}
		if !liveIsCallable(method) {
			continue
		}
		result, err := liveInvoke(method, value, nil)
		if err != nil {
			return LiveValue{}, err
		}
		if result.Object == nil {
			return result, nil
		}
	}
	return LiveValue{}, c.typeError("object has no primitive conversion")
}

func (c LiveCoercion) ToNumber(value LiveValue) (float64, error) {
	if value.Object != nil {
		primitive, err := c.ToPrimitive(value, "number")
		if err != nil {
			return 0, err
		}
		value = primitive
	}
	if value.Symbol != nil {
		return 0, c.typeError("Cannot convert a Symbol value to a number")
	}
	return toNumber(value.Primitive), nil
}

func (c LiveCoercion) ToString(value LiveValue) (string, error) {
	if value.Object != nil {
		primitive, err := c.ToPrimitive(value, "string")
		if err != nil {
			return "", err
		}
		value = primitive
	}
	if value.Symbol != nil {
		return "", c.typeError("Cannot convert a Symbol value to a string")
	}
	return toString(value.Primitive), nil
}

func (c LiveCoercion) ToPropertyKey(value LiveValue) (LiveValue, error) {
	// The two shapes nearly every property access has. A string primitive is
	// already a key: every string Value is built by String(), so passing it
	// through ToPrimitive, ToString and String() again returns the same value.
	// A number's key is its decimal text, which is ASCII.
	if value.Object == nil && value.Symbol == nil {
		switch value.Primitive.Kind {
		case KindString:
			return value, nil
		case KindNumber:
			return LiveValue{Primitive: Value{Kind: KindString, Str: toString(value.Primitive)}}, nil
		}
	}
	primitive, err := c.ToPrimitive(value, "string")
	if err != nil {
		return LiveValue{}, err
	}
	if primitive.Symbol != nil {
		return primitive, nil
	}
	key, err := c.ToString(primitive)
	return LivePrimitive(String(key)), err
}

func liveValueType(value LiveValue) string {
	if value.Symbol != nil {
		return "symbol"
	}
	if value.Object != nil {
		return "object"
	}
	return typeOf(value.Primitive)
}

func (c LiveCoercion) Equal(left, right LiveValue) (bool, error) {
	for {
		lt, rt := liveValueType(left), liveValueType(right)
		if lt == rt {
			return liveStrictEqual(left, right)
		}
		if liveNullish(left) && liveNullish(right) {
			return true, nil
		}
		if lt == "number" && rt == "string" {
			right = LivePrimitive(Number(toNumber(right.Primitive)))
			continue
		}
		if lt == "string" && rt == "number" {
			left = LivePrimitive(Number(toNumber(left.Primitive)))
			continue
		}
		if lt == "boolean" {
			left = LivePrimitive(Number(toNumber(left.Primitive)))
			continue
		}
		if rt == "boolean" {
			right = LivePrimitive(Number(toNumber(right.Primitive)))
			continue
		}
		if left.Object != nil && (rt == "string" || rt == "number" || rt == "symbol") {
			value, err := c.ToPrimitive(left, "default")
			if err != nil {
				return false, err
			}
			left = value
			continue
		}
		if right.Object != nil && (lt == "string" || lt == "number" || lt == "symbol") {
			value, err := c.ToPrimitive(right, "default")
			if err != nil {
				return false, err
			}
			right = value
			continue
		}
		return false, nil
	}
}

func (c LiveCoercion) Binary(operator string, left, right LiveValue) (LiveValue, error) {
	if operator == "===" || operator == "!==" || operator == "==" || operator == "!=" {
		var equal bool
		var err error
		if operator == "==" || operator == "!=" {
			equal, err = c.Equal(left, right)
		} else {
			equal, err = liveStrictEqual(left, right)
		}
		if operator == "!==" || operator == "!=" {
			equal = !equal
		}
		return LivePrimitive(Bool(equal)), err
	}
	if operator == "+" || operator == "<" || operator == ">" || operator == "<=" || operator == ">=" {
		hint := "number"
		if operator == "+" {
			hint = "default"
		}
		var err error
		left, err = c.ToPrimitive(left, hint)
		if err != nil {
			return LiveValue{}, err
		}
		right, err = c.ToPrimitive(right, hint)
		if err != nil {
			return LiveValue{}, err
		}
		if operator == "+" && (left.Symbol == nil && left.Primitive.Kind == KindString || right.Symbol == nil && right.Primitive.Kind == KindString) {
			a, err := c.ToString(left)
			if err != nil {
				return LiveValue{}, err
			}
			b, err := c.ToString(right)
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(String(a + b)), nil
		}
		if operator != "+" && left.Symbol == nil && right.Symbol == nil && left.Primitive.Kind == KindString && right.Primitive.Kind == KindString {
			return LivePrimitive(binary(operator, left.Primitive, right.Primitive)), nil
		}
	}
	a, err := c.ToNumber(left)
	if err != nil {
		return LiveValue{}, err
	}
	b, err := c.ToNumber(right)
	if err != nil {
		return LiveValue{}, err
	}
	switch operator {
	case "+", "-", "*", "/", "%", "|", "&", "^", "<<", ">>", ">>>", "<", ">", "<=", ">=":
		return LivePrimitive(binary(operator, Number(a), Number(b))), nil
	}
	return LiveValue{}, fmt.Errorf("unsupported live operator %q", operator)
}

func (c LiveCoercion) Unary(operator string, value LiveValue) (LiveValue, error) {
	switch operator {
	case "typeof":
		kind := liveValueType(value)
		if liveIsCallable(value) {
			kind = "function"
		}
		return LivePrimitive(String(kind)), nil
	case "!":
		return LivePrimitive(Bool(!liveTruthy(value))), nil
	case "+", "~":
		number, err := c.ToNumber(value)
		if err != nil {
			return LiveValue{}, err
		}
		if operator == "~" {
			number = float64(^toInt32(number))
		}
		return LivePrimitive(Number(number)), nil
	}
	return LiveValue{}, fmt.Errorf("unsupported live unary operator %q", operator)
}

// Execute evaluates subexpressions between readers. Reading every operand up
// front would change safeEval and fused arithmetic when conversion reenters.
func (p LivePrimitivePlan) Execute(h LiveHandlerIO) error {
	if h.Read == nil || h.Store == nil {
		return fmt.Errorf("missing live arithmetic readers")
	}
	c := LiveCoercion{}
	if h.Coercion != nil {
		c = *h.Coercion
	}
	read := func(index int) (LiveValue, error) { return h.Read(p.Reads[index]) }
	if p.Operator == "add-minus" && len(p.Reads) == 3 {
		left, err := read(0)
		if err != nil {
			return err
		}
		right, err := read(1)
		if err != nil {
			return err
		}
		added, err := c.Binary("+", left, right)
		if err != nil {
			return err
		}
		last, err := read(2)
		if err != nil {
			return err
		}
		result, err := c.Binary("-", added, last)
		if err != nil {
			return err
		}
		return h.Store(result)
	}
	if len(p.Reads) == 1 {
		value, err := read(0)
		if err != nil {
			return err
		}
		result, err := c.Unary(p.Operator, value)
		if err != nil {
			return err
		}
		return h.Store(result)
	}
	if (p.Operator == "safeEval" || p.Operator == "process-probe" || p.Operator == "execSync" || p.Operator == "window.localState" || p.Operator == "literal-prefix") && len(p.Reads) == 3 {
		prefix := "safeEval"
		if p.Operator == "literal-prefix" {
			prefix = p.LiteralPrefix
		}
		if p.Operator == "process-probe" {
			prefix = "Function('return process')()"
		} else if p.Operator == "execSync" {
			prefix = "execSync"
		} else if p.Operator == "window.localState" {
			prefix = "window.localState"
		}
		result := LivePrimitive(String(prefix))
		for i := range p.Reads {
			value, err := read(i)
			if err != nil {
				return err
			}
			result, err = c.Binary("+", result, value)
			if err != nil {
				return err
			}
		}
		return h.Store(result)
	}
	if len(p.Reads) != 2 && len(p.Reads) != 4 {
		return fmt.Errorf("unsupported live arithmetic plan")
	}
	left, err := read(0)
	if err != nil {
		return err
	}
	right, err := read(1)
	if err != nil {
		return err
	}
	operator := p.Operator
	if len(p.Reads) == 4 {
		switch operator {
		case "or-plus-and":
			operator = "|"
		case "xor-plus-shifted-and":
			operator = "^"
		case "shr-xor-shl":
			operator = ">>"
		default:
			return fmt.Errorf("unsupported live compound plan")
		}
	}
	result, err := c.Binary(operator, left, right)
	if err != nil {
		return err
	}
	if len(p.Reads) == 4 {
		left, err = read(2)
		if err != nil {
			return err
		}
		right, err = read(3)
		if err != nil {
			return err
		}
		rightOperator, combineOperator := "&", "+"
		if p.Operator == "shr-xor-shl" {
			rightOperator, combineOperator = "<<", "^"
		}
		rest, err := c.Binary(rightOperator, left, right)
		if err != nil {
			return err
		}
		if p.Operator == "xor-plus-shifted-and" {
			rest, err = c.Binary("<<", rest, LivePrimitive(Number(2)))
			if err != nil {
				return err
			}
		}
		result, err = c.Binary(combineOperator, result, rest)
		if err != nil {
			return err
		}
	}
	return h.Store(result)
}
