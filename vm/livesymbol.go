package vm

// LiveSymbol is an identity-bearing primitive/property key. The Value-only
// evaluator excludes Symbols; LiveCoercion handles their actual conversions.
type LiveSymbol struct {
	description   string
	noDescription bool
}

func NewLiveSymbol(description string) *LiveSymbol { return &LiveSymbol{description: description} }

// NewLiveSymbolWithoutDescription is Symbol() or Symbol(undefined): its
// description is undefined, not "".
func NewLiveSymbolWithoutDescription() *LiveSymbol { return &LiveSymbol{noDescription: true} }
func (s *LiveSymbol) Description() string          { return s.description }
func (s *LiveSymbol) HasDescription() bool         { return !s.noDescription }

var liveHasInstanceSymbol = NewLiveSymbol("Symbol.hasInstance")
var liveToPrimitiveSymbol = NewLiveSymbol("Symbol.toPrimitive")
var liveSpeciesSymbol = NewLiveSymbol("Symbol.species")
var liveConcatSpreadableSymbol = NewLiveSymbol("Symbol.isConcatSpreadable")
var liveToStringTagSymbol = NewLiveSymbol("Symbol.toStringTag")
var liveMatchSymbol = NewLiveSymbol("Symbol.match")
var liveReplaceSymbol = NewLiveSymbol("Symbol.replace")
var liveIteratorSymbol = NewLiveSymbol("Symbol.iterator")
var liveAsyncIteratorSymbol = NewLiveSymbol("Symbol.asyncIterator")
var liveMatchAllSymbol = NewLiveSymbol("Symbol.matchAll")
var liveSearchSymbol = NewLiveSymbol("Symbol.search")
var liveSplitSymbol = NewLiveSymbol("Symbol.split")
var liveUnscopablesSymbol = NewLiveSymbol("Symbol.unscopables")

func LiveHasInstanceKey() LiveValue      { return LiveValue{Symbol: liveHasInstanceSymbol} }
func LiveToPrimitiveKey() LiveValue      { return LiveValue{Symbol: liveToPrimitiveSymbol} }
func LiveSpeciesKey() LiveValue          { return LiveValue{Symbol: liveSpeciesSymbol} }
func LiveConcatSpreadableKey() LiveValue { return LiveValue{Symbol: liveConcatSpreadableSymbol} }
func LiveToStringTagKey() LiveValue      { return LiveValue{Symbol: liveToStringTagSymbol} }
func LiveMatchKey() LiveValue            { return LiveValue{Symbol: liveMatchSymbol} }
func LiveSplitKey() LiveValue            { return LiveValue{Symbol: liveSplitSymbol} }
func LiveReplaceKey() LiveValue          { return LiveValue{Symbol: liveReplaceSymbol} }
func LiveIteratorKey() LiveValue         { return LiveValue{Symbol: liveIteratorSymbol} }
func LiveSearchKey() LiveValue           { return LiveValue{Symbol: liveSearchSymbol} }

func liveNullish(v LiveValue) bool {
	return v.Object == nil && v.Symbol == nil && (v.Primitive.Kind == KindNull || v.Primitive.Kind == KindUndefined)
}
