package vm

import (
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/dop251/goja/parser"
)

const liveHandlerAlphabet = "qa1euBgZbTJIfL0Ontk7Cdhv4XDip2NoS8UVY5rwyz3xQH6jAWF9RsGmMKPlE"

type LiveDispatchCompiler func(factoryBody string) (LiveValue, error)
type LiveDispatchRuntime struct {
	Functions      LiveFunctionContext
	ArrayPrototype LiveValue
	Sentinel       string
	// Captures the mutable Function constructor before body/key conversions.
	// The default is a pure-Go compiler for the exact observed handler plans.
	ResolveCompiler func() (LiveDispatchCompiler, error)
}

// LiveDispatch implements the source-bound encrypted Proxy's controlled
// ordinary-intrinsic profile. The mapping array and encrypted target stay
// mutable. Arbitrary replaced radix/map/string intrinsics require further realm
// integration; unsupported valid generated JS is never silently executed.
type LiveDispatch struct {
	layout           *LiveVMLayout
	runtime          LiveDispatchRuntime
	Encoded, Mapping *LiveArray
	currentKey       LiveValue
	prefix           string
	profile          liveDispatchProfile
	initialized      bool
	cache            map[liveMapKey]LiveValue
	// fast mirrors cache for small integer slots, so the per-step opcode
	// lookup is two slice reads instead of number -> string -> number ->
	// string -> array get -> map lookup (see Get).
	fast []LiveValue
}

type LiveDispatchHandler struct {
	*LiveFunction
	Plan         LiveHandlerPlan
	EncodedIndex int64
}

func (h *LiveDispatchHandler) Execute(io LiveHandlerIO, state *LiveControlState, environment [4]LiveValue) (bool, error) {
	return h.Plan.Execute(io, state, environment)
}

func NewLiveDispatch(source string, extraction *LiveExtraction, runtime LiveDispatchRuntime) (*LiveDispatch, error) {
	if extraction == nil || len(extraction.Handlers) != liveDispatch522Profile.Handlers || extraction.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
		return nil, fmt.Errorf("dispatch source/extraction identity mismatch")
	}
	match := liveProxyPattern.FindStringSubmatch(source)
	if match == nil {
		return nil, fmt.Errorf("unsupported encrypted dispatch source")
	}
	pool, err := parseUTF16JSON([]byte(match[1]))
	if err != nil {
		return nil, err
	}
	encoded := strings.Split(pool, match[2])
	if len(encoded) != liveDispatch522Profile.Handlers+1 {
		return nil, fmt.Errorf("dispatch needs %d handlers and prefix", liveDispatch522Profile.Handlers)
	}
	mid := extraction.OriginalWords / 2
	if mid < 0 || mid >= len(extraction.Program.Ints) {
		return nil, fmt.Errorf("initial dispatch key word is unavailable")
	}
	if runtime.Sentinel == "" {
		runtime.Sentinel = "undefined"
	}
	return newLiveDispatchPool(encoded, LivePrimitive(Number(float64(extraction.Program.Ints[mid]))), runtime)
}

// The isolated original Proxy reads only the midpoint word from its program
// input. Differential fixtures supply that exact source-derived value without
// shipping a whole program snapshot. Production uses NewLiveDispatch above.
func newLiveDispatchPool(encoded []string, initialKey LiveValue, runtime LiveDispatchRuntime) (*LiveDispatch, error) {
	return newLiveDispatchPoolProfile(encoded, initialKey, runtime, liveDispatch522Profile)
}

func newLiveDispatchPoolProfile(encoded []string, initialKey LiveValue, runtime LiveDispatchRuntime, profile liveDispatchProfile) (*LiveDispatch, error) {
	if len(encoded) != profile.Handlers+1 {
		return nil, fmt.Errorf("dispatch pool size mismatch")
	}
	if runtime.Sentinel == "" {
		runtime.Sentinel = "undefined"
	}
	array, err := NewLiveArray(runtime.ArrayPrototype, runtime.Functions.Coercion, 0)
	if err != nil {
		return nil, err
	}
	mapping, err := NewLiveArray(runtime.ArrayPrototype, runtime.Functions.Coercion, 0)
	if err != nil {
		return nil, err
	}
	for i, text := range encoded {
		if err = array.Set(LivePrimitive(String(strconv.Itoa(i))), LivePrimitive(String(text))); err != nil {
			return nil, err
		}
	}
	for i := 0; i < profile.Handlers; i++ {
		if err = mapping.Set(LivePrimitive(String(strconv.Itoa(i))), LivePrimitive(Number(float64(i)))); err != nil {
			return nil, err
		}
	}
	return &LiveDispatch{runtime: runtime, Encoded: array, Mapping: mapping, currentKey: initialKey, profile: profile, cache: map[liveMapKey]LiveValue{}}, nil
}

func (d *LiveDispatch) GetPrototypeOf() (LiveValue, error) { return d.Encoded.GetPrototypeOf() }
func (d *LiveDispatch) Has(key LiveValue) (bool, error)    { return d.Encoded.Has(key) }
func (d *LiveDispatch) Set(key, value LiveValue) error {
	key, err := d.runtime.Functions.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	_, err = d.Encoded.SetWithReceiver(key, value, LiveValue{Object: d})
	return err
}
func (d *LiveDispatch) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	return d.Encoded.OwnProperty(key)
}
func (d *LiveDispatch) DefineOwnProperty(key LiveValue, property LiveProperty) (bool, error) {
	return d.Encoded.DefineOwnProperty(key, property)
}
func (d *LiveDispatch) DefinePropertyDescriptor(key LiveValue, update LivePropertyUpdate) (bool, error) {
	return liveApplyPropertyUpdate(d.Encoded, key, update)
}

func (d *LiveDispatch) Get(key LiveValue) (LiveValue, error) {
	// Fast path for what the kernel asks 800k times a solve: a non-negative
	// integer opcode, a mapping that is still a plain dense array, and a
	// handler already compiled for the slot it names. Every one of those
	// conditions is re-checked per call (the program permutes the mapping at
	// run time), and anything else takes the full path below, so the result
	// is the same value the full path returns.
	if d.initialized && key.Object == nil && key.Symbol == nil && key.Primitive.Kind == KindNumber {
		n := key.Primitive.Num
		if i := int(n); i >= 0 && float64(i) == n {
			if m := d.Mapping.LiveOrdinaryObject; m.dense && i < len(m.elems) {
				slot := m.elems[i]
				if slot.Object == nil && slot.Symbol == nil && slot.Primitive.Kind == KindNumber {
					if j := int(slot.Primitive.Num); j >= 0 && j < len(d.fast) && float64(j) == slot.Primitive.Num {
						if value := d.fast[j]; value.Object != nil {
							return value, nil
						}
					}
				}
			}
		}
	}
	key, err := d.runtime.Functions.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	return d.GetWithReceiver(key, LiveValue{Object: d})
}
func (d *LiveDispatch) GetWithReceiver(key, receiver LiveValue) (LiveValue, error) {
	c := d.runtime.Functions.Coercion
	if !d.initialized {
		if err := d.initialize(); err != nil {
			return LiveValue{}, err
		}
	}
	number, err := c.ToNumber(key)
	if err != nil {
		return LiveValue{}, err
	}
	if math.IsNaN(number) && key.Symbol == nil && key.Primitive.Str != d.runtime.Sentinel {
		function, err := NewLiveFunction(d.runtime.Functions, LiveFunctionOptions{Name: "", Length: 1, Constructor: true, Source: "function(V){E=V}"}, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			d.currentKey = LivePrimitive(Undefined())
			if len(args) > 0 {
				d.currentKey = args[0]
			}
			if os.Getenv("LIVE_VM_UNPLANNED") != "" {
				fmt.Fprintf(os.Stderr, "SETKEY d=%p -> %v (args=%d)\n", d, d.currentKey.Primitive.Num, len(args))
			}
			return LivePrimitive(Undefined()), nil
		})
		return LiveValue{Object: function}, err
	}
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return LiveValue{Object: d.Mapping}, nil
	}
	slot, err := d.Mapping.Get(LivePrimitive(String(FormatNumber(number))))
	if err != nil {
		return LiveValue{}, err
	}
	cacheKey, err := liveMapKeyOf(slot)
	if err != nil {
		return LiveValue{}, err
	}
	if value, exists := d.cache[cacheKey]; exists && liveDefined(value) {
		return value, nil
	}
	propertyKey, err := c.ToPropertyKey(slot)
	if err != nil {
		return LiveValue{}, err
	}
	encoded, err := d.Encoded.Get(propertyKey)
	if err != nil {
		return LiveValue{}, err
	}
	if encoded.Object != nil {
		return LiveValue{}, fmt.Errorf("dispatch encoded object requires mutable slice/radix intrinsic host")
	}
	if encoded.Symbol != nil || encoded.Primitive.Kind != KindString {
		return LiveValue{}, c.typeError("encoded handler has no slice method")
	}
	units := UTF16Units(encoded.Primitive.Str)
	delayed := len(units) > 0 && units[len(units)-1] == UTF16Units(d.profile.Alphabet)[1]
	compiler := d.compile
	if d.runtime.ResolveCompiler != nil {
		compiler, err = d.runtime.ResolveCompiler()
		if err != nil {
			return LiveValue{}, err
		}
		if compiler == nil {
			return LiveValue{}, fmt.Errorf("dispatch compiler resolver returned nil")
		}
	}
	bodyUnits := units
	if len(bodyUnits) > 0 {
		bodyUnits = bodyUnits[:len(bodyUnits)-1]
	}
	decodeKey := LivePrimitive(Number(d.profile.ConstKey))
	if delayed {
		decodeKey = d.currentKey
		if os.Getenv("LIVE_VM_UNPLANNED") != "" {
			fmt.Fprintf(os.Stderr, "DELAYED d=%p slot=%v key=%v\n", d, slot.Primitive.Num, decodeKey.Primitive.Num)
		}
	}
	body, err := d.decode(UTF16String(bodyUnits), decodeKey)
	if err != nil {
		return LiveValue{}, err
	}
	function, err := compiler(d.prefix + body + "}")
	if err != nil && os.Getenv("LIVE_VM_UNPLANNED") != "" {
		fmt.Fprintf(os.Stderr, "DISPATCH fail slot=%v delayed=%v key=%v const=%v mod=%v units=%d last=%d mark=%d\n",
			slot.Primitive.Num, delayed, decodeKey.Primitive.Num, d.profile.ConstKey, d.profile.Mod,
			len(units), units[len(units)-1], UTF16Units(d.profile.Alphabet)[1])
		// Which key WOULD decode this slot? Try the const key, the whole
		// encoded text as a non-delayed body, and any key named by the probe.
		try := func(label string, text string, k float64) {
			decoded, decodeErr := d.decode(text, LivePrimitive(Number(k)))
			if decodeErr != nil {
				fmt.Fprintf(os.Stderr, "  try %s key=%g decode error %v\n", label, k, decodeErr)
				return
			}
			_, parseErr := parser.ParseFile(nil, "probe.js", "(function(){"+d.prefix+decoded+"}})", 0)
			fmt.Fprintf(os.Stderr, "  try %s key=%g parses=%v head=%.60q\n", label, k, parseErr == nil, decoded)
		}
		try("const/trimmed", UTF16String(bodyUnits), d.profile.ConstKey)
		try("const/whole", UTF16String(units), d.profile.ConstKey)
		if probe, convErr := strconv.ParseFloat(os.Getenv("LIVE_VM_TRY_KEY"), 64); convErr == nil {
			try("probe/trimmed", UTF16String(bodyUnits), probe)
			try("probe/whole", UTF16String(units), probe)
		}
	}
	if err != nil {
		return LiveValue{}, err
	}
	if handler, ok := function.Object.(*LiveDispatchHandler); ok {
		handler.EncodedIndex = -1
		if propertyKey.Symbol == nil {
			if index, ok := liveArrayIndex(propertyKey.Primitive.Str); ok {
				handler.EncodedIndex = int64(index)
			}
		}
	}
	d.cache[cacheKey] = function
	if slot.Object == nil && slot.Symbol == nil && slot.Primitive.Kind == KindNumber {
		if j := int(slot.Primitive.Num); j >= 0 && j < 4096 && float64(j) == slot.Primitive.Num {
			for len(d.fast) <= j {
				d.fast = append(d.fast, LiveValue{})
			}
			d.fast[j] = function
		}
	}
	return function, nil
}

func (d *LiveDispatch) initialize() error {
	c := d.runtime.Functions.Coercion
	lengthKey := LivePrimitive(String("length"))
	length, _, err := d.Encoded.OwnProperty(lengthKey)
	if err != nil {
		return err
	}
	n := uint32(length.Value.Primitive.Num)
	var popped LiveValue
	if n != 0 {
		last := LivePrimitive(String(strconv.FormatUint(uint64(n-1), 10)))
		popped, err = d.Encoded.Get(last)
		if err != nil {
			return err
		}
		deleted, err := d.Encoded.Delete(last)
		if err != nil {
			return err
		}
		if !deleted {
			return c.typeError("cannot pop encrypted prefix")
		}
		ok, err := d.Encoded.SetWithReceiver(lengthKey, LivePrimitive(Number(float64(n-1))), LiveValue{Object: d.Encoded})
		if err != nil {
			return err
		}
		if !ok {
			return c.typeError("cannot update encrypted target length")
		}
	} else {
		popped = LivePrimitive(Undefined())
		if !length.Writable {
			return c.typeError("cannot update encrypted target length")
		}
	}
	if liveNullish(popped) {
		return c.typeError("encrypted prefix radix input is nullish")
	}
	if popped.Object != nil {
		return fmt.Errorf("dispatch prefix object requires radix object host")
	}
	text := ""
	if popped.Symbol == nil && popped.Primitive.Kind == KindString {
		text = popped.Primitive.Str
	}
	prefix, err := d.decode(text, LivePrimitive(Number(d.profile.ConstKey)))
	if err != nil {
		return err
	}
	d.prefix = prefix
	d.initialized = true
	return nil
}

// Unlike the strict input-artifact decoder, original d() treats unknown and
// end-of-input digit lookups as zero and uses JS binary64 accumulation.
func (d *LiveDispatch) decode(text string, key LiveValue) (string, error) {
	digits := map[uint16]int{}
	alphabet := UTF16Units(d.profile.Alphabet)
	base := d.profile.Base
	for i, ch := range alphabet {
		digits[ch] = i
	}
	input := UTF16Units(text)
	words := []int32{}
	for position := 0; position < len(input); {
		value, factor := 0., 1.
		for {
			digit := 0
			if position < len(input) {
				digit = digits[input[position]]
			}
			position++
			if digit < base {
				value += factor * float64(digit)
				words = append(words, toInt32(value))
				break
			}
			value += factor * float64(digit%base+base)
			factor *= float64(len(alphabet) - base)
		}
	}
	units := make([]uint16, len(words))
	c := d.runtime.Functions.Coercion
	for index, word := range words {
		sum, err := c.Binary("+", key, LivePrimitive(Number(float64(index%d.profile.Mod))))
		if err != nil {
			return "", err
		}
		value, err := c.Binary("^", LivePrimitive(Number(float64(word))), sum)
		if err != nil {
			return "", err
		}
		units[index] = uint16(toInt32(value.Primitive.Num))
	}
	return UTF16String(units), nil
}

func (d *LiveDispatch) compile(factoryBody string) (LiveValue, error) {
	if _, err := parser.ParseFile(nil, "live-dispatch-factory.js", "(function(){"+factoryBody+"})", 0); err != nil {
		if os.Getenv("LIVE_VM_UNPLANNED") != "" {
			fmt.Fprintf(os.Stderr, "UNPARSEABLE handler (%v): %s\n", err, factoryBody)
		}
		return LiveValue{}, d.runtime.Functions.Coercion.syntaxError("invalid generated handler")
	}
	if !strings.HasPrefix(factoryBody, "return function(") {
		return LiveValue{}, fmt.Errorf("valid dispatch factory requires unsupported execution")
	}
	source := strings.TrimPrefix(factoryBody, "return ")
	plan, ok := CompileLiveHandlerWithLayout(source, d.layout)
	if !ok {
		if os.Getenv("LIVE_VM_UNPLANNED") != "" {
			fmt.Fprintf(os.Stderr, "UNPLANNED handler source: %s\n", source)
		}
		return LiveValue{}, fmt.Errorf("generated handler source has no established Go execution plan")
	}
	function, err := NewLiveFunction(d.runtime.Functions, LiveFunctionOptions{Name: "", Length: 6, Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, fmt.Errorf("direct handler Call requires VM reader/state boundary integration")
	})
	if err != nil {
		return LiveValue{}, err
	}
	handler := &LiveDispatchHandler{LiveFunction: function, Plan: plan, EncodedIndex: -1}
	function.identity = handler
	prototype, err := function.Get(LivePrimitive(String("prototype")))
	if err != nil {
		return LiveValue{}, err
	}
	if err = prototype.Object.Set(LivePrimitive(String("constructor")), LiveValue{Object: handler}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: handler}, nil
}
