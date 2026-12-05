package vm

import ()

// liveDispatchProfile holds the per-build constants of the encrypted handler
// Proxy. Everything here was read out of the original source and confirmed by
// running it (evidence/2026-10-19/ips904/ for 904). The profile exists so that
// a build's constants are declared in one place instead of being assumed.
type liveDispatchProfile struct {
	Alphabet string  // radix alphabet T
	Base     int     // d(_, T, base)
	Mod      int     // char key is constKey + (index mod Mod)
	ConstKey float64 // key used unless the item carries the delayed marker
	Handlers int     // handler slots, excluding the trailing prefix item
}

// Build j-1.2.522: 189 handlers, alphabet of 61 units at base 46, key 26 with
// index mod 11.
var liveDispatch522Profile = liveDispatchProfile{
	Alphabet: liveHandlerAlphabet, Base: 46, Mod: 11, ConstKey: 26, Handlers: 189,
}

// Build j-1.2.904: 186 handlers, a different 61-unit alphabet at base 49, key
// 72 with index mod 25. The constant key is written in the source as the
// obfuscated sum 23+54-60+21-8-26+30+72-17-17.
var liveDispatch904Profile = liveDispatchProfile{
	Alphabet: "SUxZuvMmtBcFg96AfjyKlGJDW0CL8q7hs3bTYIpOnrR1dko4NEzQViaePw25X",
	Base:     49, Mod: 25, ConstKey: 72, Handlers: 186,
}
