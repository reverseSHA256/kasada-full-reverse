package vm

import "fmt"

// V8 error stack with Error.stackTraceLimit=0, observed in Node v24.21.0
// (evidence/2026-10-17/messages/original/stack-node*.json): every error gets an
// own non-enumerable configurable accessor "stack" defined before "message",
// whose getter/setter are shared functions ("" length 0 / "" length 1). The
// header is formatted lazily on first read from name and message (not
// toString) and then cached; assignment replaces the cached value. Frames are
// absent by the declared limit; real stack frames are not modelled.
type liveErrorStack struct {
	getter, setter *LiveFunction
	cache          map[LiveObject]LiveValue
	// frames are captured when the error is created (V8 captures at
	// construction, formats on first read).
	frames map[LiveObject][]string
}

// EnableV8HeaderStack installs the declared stackTraceLimit=0 profile.
func (r *LiveCoreRealm) EnableV8HeaderStack() error {
	s := &liveErrorStack{cache: map[LiveObject]LiveValue{}, frames: map[LiveObject][]string{}}
	var err error
	s.getter, err = r.NativeFunction("", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, fmt.Errorf("error stack getter receiver is not established")
		}
		if v, ok := s.cache[this.Object]; ok {
			return v, nil
		}
		v, err := r.v8ErrorHeader(this)
		if err != nil {
			return LiveValue{}, err
		}
		if frames := s.frames[this.Object]; len(frames) > 0 {
			text := v.Primitive.Str
			for _, frame := range frames {
				text += "\n    at " + frame
			}
			v = LivePrimitive(String(text))
		}
		s.cache[this.Object] = v
		return v, nil
	})
	if err != nil {
		return err
	}
	s.setter, err = r.NativeFunction("", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, fmt.Errorf("error stack setter receiver is not established")
		}
		s.cache[this.Object] = liveArgument(args, 0)
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		return err
	}
	r.errorStack = s
	return nil
}

func (r *LiveCoreRealm) installErrorStack(o *LiveOrdinaryObject) error {
	if r.errorStack == nil {
		return nil
	}
	if r.StackFrames != nil {
		if frames := r.StackFrames(r.nativeTop); len(frames) > 0 {
			var key LiveObject = o
			if o.identity != nil {
				key = o.identity
			}
			r.errorStack.frames[key] = frames
		}
	}
	_, err := o.DefineOwnProperty(LivePrimitive(String("stack")), LiveProperty{Accessor: true, Getter: LiveValue{Object: r.errorStack.getter}, Setter: LiveValue{Object: r.errorStack.setter}, Configurable: true})
	return err
}

func (r *LiveCoreRealm) v8ErrorHeader(e LiveValue) (LiveValue, error) {
	text := func(k, fallback string) (string, error) {
		v, err := e.Object.Get(LivePrimitive(String(k)))
		if err != nil {
			return "", err
		}
		if !liveDefined(v) {
			return fallback, nil
		}
		return r.Coercion.ToString(v)
	}
	name, err := text("name", "Error")
	if err != nil {
		return LiveValue{}, err
	}
	msg, err := text("message", "")
	if err != nil {
		return LiveValue{}, err
	}
	switch {
	case name == "":
		return LivePrimitive(String(msg)), nil
	case msg == "":
		return LivePrimitive(String(name)), nil
	}
	return LivePrimitive(String(name + ": " + msg)), nil
}

// liveV8ReceiverFrame is V8's method frame name: "Type.method" for a
// primitive or object receiver, bare "method" for undefined/null.
func liveV8ReceiverFrame(receiver LiveValue, method string) string {
	if receiver.Object == nil {
		switch receiver.Primitive.Kind {
		case KindNumber:
			return "Number." + method
		case KindString:
			return "String." + method
		case KindBoolean:
			return "Boolean." + method
		}
		return method
	}
	return "Object." + method
}
