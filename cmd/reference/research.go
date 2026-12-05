package main

// This file assembles reference experiments. It does not implement a VM or
// substitute Go behavior for the original JavaScript oracle.

const researchFixtures = `
function makeFixture(name){
 var object={};
 if(name==="arrayPrototypeSetter"){
  var proto=Array.prototype,previous=Object.getOwnPropertyDescriptor(proto,"0");
  Object.defineProperty(proto,"0",{configurable:true,set:function(value){
   if(this===I.o[9])events.push("args:set:0");
   Object.defineProperty(this,"0",{value:value,writable:true,enumerable:true,configurable:true});
  }});
  cleanups.push(function(){if(previous)Object.defineProperty(proto,"0",previous);else delete proto[0]});return object;
 }
 if(name==="arrayConstructor"){
  var original=GL.Array;GL.Array=function(n){events.push("Array:"+n);return new original(n)};
  cleanups.push(function(){GL.Array=original});return object;
 }
 if(name==="generatorTryCatch")return [[0,2,6,9]];
 if(name==="generatorTryFinally")return [[0,,2,5]];
 if(name==="globalGetter"){Object.defineProperty(O,"x",{configurable:true,get:function(){events.push("global:x");return 3}});return O}
 if(name==="getter")Object.defineProperty(object,"x",{get:function(){events.push("get:x");return 7}});
 else if(name==="setter")Object.defineProperty(object,"x",{set:function(v){events.push("set:x:"+v);this.got=v}});
 else if(name==="proxy")return new Proxy({x:7},{
  get:function(t,k){events.push("get:"+String(k));return Reflect.get(t,k)},
  set:function(t,k,v){events.push("set:"+String(k)+":"+v);return Reflect.set(t,k,v)},
  has:function(t,k){events.push("has:"+String(k));return Reflect.has(t,k)},
  deleteProperty:function(t,k){events.push("delete:"+String(k));return Reflect.deleteProperty(t,k)}
 });
 else if(name==="valueOf")object.valueOf=function(){events.push("valueOf");return 3};
 else if(name==="primitiveHints")object[Symbol.toPrimitive]=function(hint){events.push("primitive:"+hint);return hint==="string"?"x":3};
 else if(name==="primitiveFallback"){
  object.valueOf=function(){events.push("valueOf:object");return object};
  object.toString=function(){events.push("toString:4");return "4"};
 }
 else if(name==="throwingPrimitive")object[Symbol.toPrimitive]=function(hint){events.push("primitive:throw:"+hint);throw 23};
 else if(name==="keyMutatesR7")object[Symbol.toPrimitive]=function(hint){events.push("key:"+hint);I.o[7]=9;return "x"};
 else if(name==="getterCallsVM")Object.defineProperty(object,"x",{get:function(){events.push("getter:enter");var result=I.o[8]();events.push("getter:leave");return result}});
 else if(name==="throwingGetter")Object.defineProperty(object,"x",{get:function(){events.push("get:throw");throw 17}});
 else if(name==="unboundMethod")object.x=function(){"use strict";events.push(this===object?"bound":"unbound");return this===undefined};
 else throw new Error("unknown reference fixture "+name);
 return object;
}
`

func researchCases() ([]frameCase, error) {
	key := func(s string) str {
		k, ok := tableString(s)
		if !ok {
			panic("missing experiment string: " + s)
		}
		return k
	}
	fixture := func(s string) map[string]any { return map[string]any{"fixture": s} }
	type spec struct {
		name, note          string
		init, expect, after map[string]any
		body                func(*asm)
	}
	// A resolved Promise and its VM callback are built through the original
	// op36/55/59 handlers, not through a replacement Promise implementation.
	resolved := func(a *asm) {
		a.op(19, lit(1), lit(0)).op(36, reg(5)).op(0, reg(5), key("resolve"), reg(6)).op(49, reg(9)).op(37, reg(9), lit(0), lit(7)).op(55, reg(5), reg(6), reg(9)).op(52, reg(2), reg(10))
	}
	attach := func(a *asm, promise, callback reg, reject bool) {
		a.op(0, promise, key("then"), reg(6)).op(49, reg(9))
		if reject {
			a.op(37, reg(9), lit(0), tagUndefined).op(37, reg(9), lit(1), callback)
		} else {
			a.op(37, reg(9), lit(0), callback)
		}
		a.op(55, promise, reg(6), reg(9))
	}
	appendDigit := func(a *asm, digit lit) {
		a.op(56, lit(1), reg(12)).op(33, reg(12), lit(10), reg(13)).op(43, reg(13), digit, reg(14)).op(28, lit(1), reg(14))
	}
	generatorMain := func(a *asm, method string) {
		a.op(19, lit(1), lit(0)).op(19, lit(2), reg(30)).op(59, ref("generator"), lit(0), lit(0), reg(8)).op(71, reg(20)).op(0, reg(20), key("mark"), reg(21))
		a.op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(55, reg(20), reg(21), reg(9)).op(69, reg(8), reg(11)).op(0, reg(11), key("next"), reg(12)).op(49, reg(13))
		a.op(55, reg(11), reg(12), reg(13)).op(52, reg(2), reg(14)).op(56, lit(1), reg(16))
		if method != "next" {
			value := lit(99)
			if method == "throw" {
				value = 23
			}
			a.op(0, reg(11), key(method), reg(12)).op(37, reg(13), lit(0), value)
		}
		a.op(55, reg(11), reg(12), reg(13)).op(52, reg(2), reg(15))
		if method == "throw" {
			a.op(0, reg(11), key("next"), reg(12)).op(49, reg(13)).op(55, reg(11), reg(12), reg(13)).op(52, reg(2), reg(17))
		}
		a.op(72)
		a.label("generator").op(5, lit(50)).op(56, lit(50), reg(6)).op(71, reg(7)).op(0, reg(7), key("wrap"), reg(9)).op(59, ref("inner"), lit(0), lit(1), reg(10)).op(56, lit(2), reg(16))
		a.op(49, reg(11)).op(37, reg(11), lit(0), reg(10)).op(37, reg(11), lit(1), reg(6)).op(37, reg(11), lit(2), tagUndefined).op(37, reg(11), lit(3), reg(16)).op(55, reg(7), reg(9), reg(11)).op(65, reg(2))
		a.label("inner").op(0, reg(4), key("next"), reg(5))
	}
	contextCall := func(a *asm, method string, args ...word) {
		a.op(0, reg(4), key(method), reg(7)).op(49, reg(8))
		for j, arg := range args {
			a.op(37, reg(8), lit(j), arg)
		}
		a.op(55, reg(4), reg(7), reg(8)).op(65, reg(2))
	}
	specs := []spec{
		{"getter_runs_original_vm_prop_get", "op0 invokes an accessor once and stores its return", map[string]any{"5": fixture("getter")}, map[string]any{"R10": 7, "events": "get:x"}, nil, func(a *asm) { a.op(0, reg(5), key("x"), reg(10)).op(72) }},
		{"setter_runs_original_vm_prop_set", "op37 invokes the setter with the assigned value", map[string]any{"5": fixture("setter")}, map[string]any{"R5.got": 5, "events": "set:x:5"}, nil, func(a *asm) { a.op(37, reg(5), key("x"), lit(5)).op(72) }},
		{"proxy_get_set_has_delete_order", "property handlers dispatch through the object's native Proxy traps", map[string]any{"5": fixture("proxy")}, map[string]any{"R10": 7, "R11": true, "R12": true, "events": "get:x,set:x:5,has:x,delete:x"}, nil, func(a *asm) {
			a.op(0, reg(5), key("x"), reg(10)).op(37, reg(5), key("x"), lit(5)).op(8, key("x"), reg(5), reg(11)).op(45, reg(5), key("x"), reg(12)).op(72)
		}},
		{"object_valueOf_during_add", "an arithmetic handler can run arbitrary user code via ToPrimitive", map[string]any{"5": fixture("valueOf")}, map[string]any{"R10": 7, "events": "valueOf"}, nil, func(a *asm) { a.op(43, reg(5), lit(4), reg(10)).op(72) }},
		{"object_primitive_hints", "addition, unary number conversion, and property keys supply different Symbol.toPrimitive hints", map[string]any{"5": fixture("primitiveHints"), "6": map[string]any{"x": 9}}, map[string]any{"R10": 7, "R11": 3, "R12": 9, "events": "primitive:default,primitive:number,primitive:string"}, nil, func(a *asm) {
			a.op(43, reg(5), lit(4), reg(10)).op(54, reg(5), reg(11)).op(0, reg(6), reg(5), reg(12)).op(72)
		}},
		{"object_number_conversion_fallback", "ToNumber tries valueOf before toString when the first method returns an object", map[string]any{"5": fixture("primitiveFallback")}, map[string]any{"R10": 4, "events": "valueOf:object,toString:4"}, nil, func(a *asm) {
			a.op(54, reg(5), reg(10)).op(72)
		}},
		{"object_coercion_exception_caught", "a throwing Symbol.toPrimitive enters VM catch and leaves the destination unchanged", map[string]any{"5": fixture("throwingPrimitive"), "11": 99}, map[string]any{"R10": 23, "R11": 99, "pending": false, "events": "primitive:throw:number"}, nil, func(a *asm) {
			a.op(4, ref("caught")).op(54, reg(5), reg(11)).op(72).label("caught").op(70, reg(10)).op(80).op(72)
		}},
		{"sibling_closures_share_parent_slot", "a writer and reader created in one frame alias the same scope slot across separate native calls", nil, map[string]any{"R10": 42, "R11": 8, "scope:1": 8}, nil, func(a *asm) {
			a.op(19, lit(1), lit(42)).op(59, ref("reader"), lit(0), lit(0), reg(8)).op(59, ref("writer"), lit(0), lit(0), reg(18))
			a.op(69, reg(8), reg(10)).op(69, reg(18), reg(12)).op(69, reg(8), reg(11)).op(72)
			a.label("reader").op(56, lit(1), reg(5)).op(65, reg(5)).label("writer").op(28, lit(1), lit(8)).op(67)
		}},
		{"property_key_conversion_runtime_order", "Node/goja read the assignment RHS before key conversion (ES2026); Frida QJS converts first (ES2024). Preserve this observed engine difference.", map[string]any{"5": map[string]any{}, "6": fixture("keyMutatesR7"), "7": 5}, map[string]any{"R5.x": 5, "R7": 9, "events": "key:string"}, nil, func(a *asm) { a.op(37, reg(5), reg(6), reg(7)).op(72) }},
		{"getter_reenters_vm_and_mutates_scope", "a native getter can synchronously invoke a VM closure on a fresh frame sharing the captured scope", map[string]any{"5": fixture("getterCallsVM")}, map[string]any{"R10": 42, "scope:1": 8, "events": "getter:enter,getter:leave"}, nil, func(a *asm) {
			a.op(19, lit(1), lit(0)).op(59, ref("callback"), lit(0), lit(0), reg(8)).op(0, reg(5), key("x"), reg(10)).op(72).label("callback").op(28, lit(1), lit(8)).op(65, lit(42))
		}},
		{"getter_exception_enters_vm_catch", "a native getter's exception is caught by the original U/D path", map[string]any{"5": fixture("throwingGetter")}, map[string]any{"R10": 17, "pending": false, "events": "get:throw"}, nil, func(a *asm) {
			a.op(4, ref("caught")).op(0, reg(5), key("x"), reg(11)).op(72).label("caught").op(70, reg(10)).op(80).op(72)
		}},
		{"global_and_object_getter_read_order", "op39 can invoke a getter too; original opcode order is observable and must constrain decompiler inlining", map[string]any{"5": fixture("getter"), "6": fixture("globalGetter")}, map[string]any{"R10": 10, "events": "get:x,global:x"}, nil, func(a *asm) {
			a.op(0, reg(5), key("x"), reg(8)).op(39, key("x"), reg(9)).op(43, reg(9), reg(8), reg(10)).op(72)
		}},
		{"property_function_called_unbound", "op69 calls a function read from a property without binding the property owner as this", map[string]any{"5": fixture("unboundMethod")}, map[string]any{"R10": true, "events": "unbound"}, nil, func(a *asm) {
			a.op(0, reg(5), key("x"), reg(8)).op(69, reg(8), reg(10)).op(72)
		}},
		{"try_state_slot_read_after_restore", "op34 stores a record in the scope slot and op14 clears its value while leaving the slot present for op56", nil, map[string]any{"R10": map[string]any{"undef": true}}, nil, func(a *asm) {
			a.op(19, lit(1), lit(7)).op(34, lit(1)).op(14, lit(1)).op(56, lit(1), reg(10)).op(72)
		}},
		{"scope_lookup_before_local_declaration", "before op10 creates an inner slot, op56 reads the outer slot even when the inner function declares the same slot later", nil, map[string]any{"R10.0": 42, "R10.1": 7, "scope:1": 42}, nil, func(a *asm) {
			a.op(19, lit(1), lit(42)).op(59, ref("inner"), lit(0), lit(0), reg(8)).op(69, reg(8), reg(10)).op(72).label("inner").op(56, lit(1), reg(11)).op(10, lit(1)).op(19, lit(1), lit(7)).op(56, lit(1), reg(12)).op(49, reg(13)).op(37, reg(13), lit(0), reg(11)).op(37, reg(13), lit(1), reg(12)).op(65, reg(13))
		}},
		{"call_argument_array_prototype_setter", "op49 creates an intrinsic array but op37 still invokes an inherited numeric setter; argument packing must preserve that effect", map[string]any{"5": map[string]any{"global": "Math.abs"}, "30": fixture("arrayPrototypeSetter")}, map[string]any{"R10": 5, "events": "args:set:0"}, nil, func(a *asm) {
			a.op(49, reg(9)).op(37, reg(9), lit(0), lit(-5)).op(55, tagUndefined, reg(5), reg(9)).op(52, reg(2), reg(10)).op(72)
		}},
		{"call_argument_array_constructor", "op11 reads the mutable global Array constructor; replacing the allocation with a call argument list removes observable code", map[string]any{"5": map[string]any{"global": "Math.abs"}, "30": fixture("arrayConstructor")}, map[string]any{"R10": 5, "events": "Array:1"}, nil, func(a *asm) {
			a.op(11, lit(1), reg(9)).op(37, reg(9), lit(0), lit(-5)).op(55, tagUndefined, reg(5), reg(9)).op(52, reg(2), reg(10)).op(72)
		}},
		{"regenerator_catch_yield_finally_return", "the exact bundled runtime catches a throw from a VM inner closure, yields the caught value, then runs finally and returns", map[string]any{"30": fixture("generatorTryCatch")}, map[string]any{"R14.value": 9, "R14.done": false, "R15.value": 10, "R15.done": true, "R16": 0, "scope:1": 1}, nil, func(a *asm) {
			generatorMain(a, "next")
			a.op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("state2")).op(37, reg(4), key("prev"), lit(0)).op(85, lit(9))
			a.label("state2").op(84, reg(5), lit(2), reg(6)).op(86, reg(6), ref("state6")).op(37, reg(4), key("prev"), lit(2)).op(0, reg(4), key("catch"), reg(7)).op(49, reg(8)).op(37, reg(8), lit(0), lit(0)).op(55, reg(4), reg(7), reg(8)).op(37, reg(4), key("next"), lit(6)).op(65, reg(2))
			a.label("state6").op(84, reg(5), lit(6), reg(6)).op(86, reg(6), ref("state9")).op(37, reg(4), key("prev"), lit(6)).op(28, lit(1), lit(1))
			contextCall(a, "finish", lit(6))
			a.label("state9").op(84, reg(5), lit(9), reg(6)).op(86, reg(6), ref("end")).op(37, reg(4), key("prev"), lit(9))
			contextCall(a, "abrupt", key("return"), lit(10))
			a.label("end")
			contextCall(a, "stop")
		}},
		{"regenerator_return_runs_finally", "context.abrupt(return,7) preserves the return while routing execution through context.finish(2)", map[string]any{"30": fixture("generatorTryFinally")}, map[string]any{"R14.value": 7, "R14.done": true, "R15.done": true, "scope:1": 1}, nil, func(a *asm) {
			generatorMain(a, "next")
			a.op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("state2")).op(37, reg(4), key("prev"), lit(0))
			contextCall(a, "abrupt", key("return"), lit(7))
			a.label("state2").op(84, reg(5), lit(2), reg(6)).op(86, reg(6), ref("end")).op(37, reg(4), key("prev"), lit(2)).op(28, lit(1), lit(1))
			contextCall(a, "finish", lit(2))
			a.label("end")
			contextCall(a, "stop")
		}},
		{"regenerator_iterator_throw_enters_catch", "iterator.throw(23) at a suspended yield transfers to the bundled context catch entry; catch can yield and then complete", map[string]any{"30": fixture("generatorTryCatch")}, map[string]any{"R14.value": 5, "R14.done": false, "R15.value": 23, "R15.done": false, "R17.value": 10, "R17.done": true, "scope:1": 1}, nil, func(a *asm) {
			generatorMain(a, "throw")
			a.op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("state2")).op(37, reg(4), key("prev"), lit(0)).op(37, reg(4), key("next"), lit(1)).op(65, lit(5))
			a.label("state2").op(84, reg(5), lit(2), reg(6)).op(86, reg(6), ref("state6")).op(37, reg(4), key("prev"), lit(2)).op(0, reg(4), key("catch"), reg(7)).op(49, reg(8)).op(37, reg(8), lit(0), lit(0)).op(55, reg(4), reg(7), reg(8)).op(37, reg(4), key("next"), lit(6)).op(65, reg(2))
			a.label("state6").op(84, reg(5), lit(6), reg(6)).op(86, reg(6), ref("state9")).op(37, reg(4), key("prev"), lit(6)).op(28, lit(1), lit(1))
			contextCall(a, "finish", lit(6))
			a.label("state9").op(84, reg(5), lit(9), reg(6)).op(86, reg(6), ref("end")).op(37, reg(4), key("prev"), lit(9))
			contextCall(a, "abrupt", key("return"), lit(10))
			a.label("end")
			contextCall(a, "stop")
		}},
		{"regenerator_iterator_return_runs_finally", "iterator.return(99) while suspended at yield runs the bundled context's finally block and returns 99", map[string]any{"30": fixture("generatorTryFinally")}, map[string]any{"R14.value": 5, "R14.done": false, "R15.value": 99, "R15.done": true, "R16": 0, "scope:1": 1}, nil, func(a *asm) {
			generatorMain(a, "return")
			a.op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("state2")).op(37, reg(4), key("prev"), lit(0)).op(37, reg(4), key("next"), lit(2)).op(65, lit(5))
			a.label("state2").op(84, reg(5), lit(2), reg(6)).op(86, reg(6), ref("end")).op(37, reg(4), key("prev"), lit(2)).op(28, lit(1), lit(1))
			contextCall(a, "finish", lit(2))
			a.label("end")
			contextCall(a, "stop")
		}},
		{"promise_then_runs_after_vm_returns", "then callback starts after synchronous U has returned; it enters nested U and updates captured scope", nil, map[string]any{"scope:1": 0, "notVisited": "callback"}, map[string]any{"scope:1": 7, "visited": "callback"}, func(a *asm) {
			resolved(a)
			a.op(59, ref("callback"), lit(0), lit(1), reg(8))
			attach(a, reg(10), reg(8), false)
			a.op(72).label("callback").op(28, lit(1), reg(4)).op(67)
		}},
		{"regenerator_async_await_vm_continuation", "the exact W.async/W.awrap runtime suspends a VM inner closure on a Promise, resumes it with ctx.sent, and resolves the returned Promise", nil, map[string]any{"scope:1": 0, "visited": "inner", "notVisited": "observer"}, map[string]any{"scope:1": 8, "visited": "observer"}, func(a *asm) {
			a.op(19, lit(1), lit(0)).op(59, ref("inner"), lit(0), lit(1), reg(8)).op(59, ref("observer"), lit(0), lit(1), reg(18)).op(71, reg(20)).op(0, reg(20), key("async"), reg(21)).op(49, reg(9)).op(49, reg(17)).op(36, reg(5))
			a.op(37, reg(9), lit(0), reg(8)).op(37, reg(9), lit(1), tagUndefined).op(37, reg(9), lit(2), tagUndefined).op(37, reg(9), lit(3), reg(17)).op(37, reg(9), lit(4), reg(5)).op(55, reg(20), reg(21), reg(9)).op(52, reg(2), reg(10))
			attach(a, reg(10), reg(18), false)
			a.op(72)
			a.label("inner").op(0, reg(4), key("next"), reg(5)).op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("state2")).op(37, reg(4), key("prev"), lit(0)).op(37, reg(4), key("next"), lit(2))
			a.op(36, reg(20)).op(0, reg(20), key("resolve"), reg(21)).op(49, reg(22)).op(37, reg(22), lit(0), lit(7)).op(55, reg(20), reg(21), reg(22)).op(52, reg(2), reg(10)).op(71, reg(20)).op(0, reg(20), key("awrap"), reg(21)).op(49, reg(22)).op(37, reg(22), lit(0), reg(10)).op(55, reg(20), reg(21), reg(22)).op(65, reg(2))
			a.label("state2").op(84, reg(5), lit(2), reg(6)).op(86, reg(6), ref("end")).op(37, reg(4), key("prev"), lit(2)).op(0, reg(4), key("sent"), reg(6)).op(43, reg(6), lit(1), reg(12))
			contextCall(a, "abrupt", key("return"), reg(12))
			a.label("end")
			contextCall(a, "stop")
			a.label("observer").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_sibling_callbacks_fifo", "two reactions attached to the same fulfilled Promise run in registration order", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 12, "order:first,second": "first,second"}, func(a *asm) {
			resolved(a)
			a.op(59, ref("first"), lit(0), lit(1), reg(8)).op(59, ref("second"), lit(0), lit(1), reg(18))
			attach(a, reg(10), reg(8), false)
			attach(a, reg(10), reg(18), false)
			a.op(72).label("first")
			appendDigit(a, 1)
			a.op(67).label("second")
			appendDigit(a, 2)
			a.op(67)
		}},
		{"promise_nested_registration_order", "a reaction registered inside the first callback queues behind an existing sibling and ahead of the first callback's chained observer", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 1234, "order:first,second,nested,chained": "first,second,nested,chained"}, func(a *asm) {
			resolved(a)
			a.op(19, lit(2), reg(10)).op(59, ref("first"), lit(0), lit(1), reg(8)).op(59, ref("second"), lit(0), lit(1), reg(18)).op(59, ref("chained"), lit(0), lit(1), reg(28))
			attach(a, reg(10), reg(8), false)
			a.op(52, reg(2), reg(20))
			attach(a, reg(10), reg(18), false)
			attach(a, reg(20), reg(28), false)
			a.op(72).label("first")
			appendDigit(a, 1)
			a.op(56, lit(2), reg(10)).op(59, ref("nested"), lit(0), lit(1), reg(8))
			attach(a, reg(10), reg(8), false)
			a.op(67).label("second")
			appendDigit(a, 2)
			a.op(67).label("nested")
			appendDigit(a, 3)
			a.op(67).label("chained")
			appendDigit(a, 4)
			a.op(67)
		}},
		{"promise_chain_uses_vm_return", "a VM reaction's return value resolves the next Promise and reaches the next VM callback", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 8, "order:first,second": "first,second"}, func(a *asm) {
			resolved(a)
			a.op(59, ref("first"), lit(0), lit(1), reg(8)).op(59, ref("second"), lit(0), lit(1), reg(18))
			attach(a, reg(10), reg(8), false)
			a.op(52, reg(2), reg(20))
			attach(a, reg(20), reg(18), false)
			a.op(72).label("first").op(43, reg(4), lit(1), reg(5)).op(65, reg(5)).label("second").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_chain_adopts_returned_promise", "a VM callback returning an existing Promise adopts its result before invoking the next callback", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 7, "order:first,second": "first,second"}, func(a *asm) {
			resolved(a)
			a.op(19, lit(2), reg(10)).op(59, ref("first"), lit(0), lit(1), reg(8)).op(59, ref("second"), lit(0), lit(1), reg(18))
			attach(a, reg(10), reg(8), false)
			a.op(52, reg(2), reg(20))
			attach(a, reg(20), reg(18), false)
			a.op(72).label("first").op(56, lit(2), reg(5)).op(65, reg(5)).label("second").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_missing_callback_passes_value", "then(undefined) forwards the original fulfillment to the next VM reaction", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 7, "visited": "observer"}, func(a *asm) {
			resolved(a)
			a.op(52, tagUndefined, reg(8))
			attach(a, reg(10), reg(8), false)
			a.op(52, reg(2), reg(20)).op(59, ref("observer"), lit(0), lit(1), reg(18))
			attach(a, reg(20), reg(18), false)
			a.op(72).label("observer").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_finally_preserves_value", "a fulfilled finally callback receives no argument and its ordinary return value does not replace the original fulfillment", nil, map[string]any{"scope:1": 0}, map[string]any{"scope:1": 12, "scope:2": 7, "scope:3": map[string]any{"undef": true}, "order:finalizer,observer": "finalizer,observer"}, func(a *asm) {
			resolved(a)
			a.op(19, lit(2), lit(0)).op(19, lit(3), lit(99)).op(59, ref("finalizer"), lit(0), lit(0), reg(8)).op(59, ref("observer"), lit(0), lit(1), reg(18))
			a.op(0, reg(10), key("finally"), reg(6)).op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(55, reg(10), reg(6), reg(9)).op(52, reg(2), reg(20))
			attach(a, reg(20), reg(18), false)
			a.op(72).label("finalizer")
			appendDigit(a, 1)
			a.op(28, lit(3), reg(4)).op(65, lit(99)).label("observer")
			appendDigit(a, 2)
			a.op(28, lit(2), reg(4)).op(67)
		}},
		{"promise_finally_throw_replaces_fulfillment", "a VM throw in finally turns an originally fulfilled chain into a rejection", nil, map[string]any{"scope:1": 0, "pending": false}, map[string]any{"scope:1": 23, "pending": false, "order:finalizer,rejected": "finalizer,rejected"}, func(a *asm) {
			resolved(a)
			a.op(59, ref("finalizer"), lit(0), lit(0), reg(8)).op(59, ref("rejected"), lit(0), lit(1), reg(18))
			a.op(0, reg(10), key("finally"), reg(6)).op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(55, reg(10), reg(6), reg(9)).op(52, reg(2), reg(20))
			attach(a, reg(20), reg(18), true)
			a.op(72).label("finalizer").op(85, lit(23)).label("rejected").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_vm_throw_becomes_rejection", "throwing out of a VM reaction rejects its Promise; the rejection callback receives that value without setting main-frame pending exception", nil, map[string]any{"scope:1": 0, "pending": false}, map[string]any{"scope:1": 9, "pending": false, "order:throws,rejected": "throws,rejected"}, func(a *asm) {
			resolved(a)
			a.op(59, ref("throws"), lit(0), lit(1), reg(8)).op(59, ref("rejected"), lit(0), lit(1), reg(18))
			attach(a, reg(10), reg(8), false)
			a.op(52, reg(2), reg(20))
			attach(a, reg(20), reg(18), true)
			a.op(72).label("throws").op(85, lit(9)).label("rejected").op(28, lit(1), reg(4)).op(67)
		}},
		{"promise_callback_keeps_returned_creator_scope", "an async closure retains its creator's scope after the creator has returned", nil, map[string]any{"scope:1": 0, "notVisited": "callback"}, map[string]any{"scope:1": 42, "visited": "callback"}, func(a *asm) {
			resolved(a)
			a.op(19, lit(2), reg(10)).op(59, ref("creator"), lit(0), lit(0), reg(8)).op(69, reg(8), reg(11)).op(72).label("creator").op(19, lit(5), lit(42)).op(56, lit(2), reg(10)).op(59, ref("callback"), lit(0), lit(1), reg(8))
			attach(a, reg(10), reg(8), false)
			a.op(65, reg(2)).label("callback").op(56, lit(5), reg(12)).op(28, lit(1), reg(12)).op(67)
		}},
	}
	var out []frameCase
	for _, s := range specs {
		a := newAsm()
		a.op(72).label("main")
		s.body(a)
		words, err := a.build()
		if err != nil {
			return nil, err
		}
		c := frameCase{Name: s.name, Note: s.note, Words: words, Labels: a.labels, Init: s.init, Expect: s.expect, After: s.after}
		if s.name == "property_key_conversion_runtime_order" {
			c.RuntimeExpect = map[string]map[string]any{"qjs": {"R5.x": 9}}
		}
		if s.after != nil {
			c.Checkpoints = 8
		}
		out = append(out, c)
	}
	return out, nil
}
