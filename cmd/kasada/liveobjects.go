package main

import (
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const liveObjectsHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
var events=[],outputs=[],parent=Object.create(null),subject=Object.create(parent),key="x",symbol=Symbol("key");
function wire(value){if(value===undefined)return "undefined";if(value===null)return "null";if(typeof value==="symbol")return "symbol:"+value.description;return typeof value+":"+String(value)}
function getter(){events.push("getter:"+(this===subject));if(mode==="getter-throw")throw 53;return 5}
function setter(value){events.push("setter:"+(this===subject)+":"+wire(value));if(mode==="setter-throw")throw 53;this.y=value}
function data(target,k,value,writable,configurable){Object.defineProperty(target,k,{value:value,writable:writable,enumerable:true,configurable:configurable})}
switch(mode){
case "inherited-data":data(parent,key,7,true,true);break;
case "inherited-readonly":data(parent,key,7,false,true);break;
case "inherited-setter":case "setter-throw":Object.defineProperty(parent,key,{get:getter,set:setter,enumerable:true,configurable:true});break;
case "inherited-getter":case "getter-throw":Object.defineProperty(parent,key,{get:getter,enumerable:true,configurable:true});break;
case "own-accessor":Object.defineProperty(subject,key,{get:getter,set:setter,enumerable:true,configurable:true});break;
case "nonextensible":Object.preventExtensions(subject);break;
case "own-readonly":data(subject,key,7,false,true);break;
case "own-locked":data(subject,key,7,true,false);break;
case "inherited-undefined":data(parent,key,undefined,true,true);break;
case "null-prototype":subject=Object.create(null);data(subject,key,7,true,true);break;
case "object-key":case "key-throws":data(subject,key,7,true,true);key={[Symbol.toPrimitive]:function(hint){events.push("key:"+hint);if(mode==="key-throws")throw 53;return "x"}};break;
case "symbol-key":key=symbol;data(subject,key,7,true,true);break;
default:data(subject,key,7,true,true);
}
var args=op===121?[subject,key,23]:op===27||op===155?[key,subject]:[subject,key],position=0,error="",returned;
function read(kind){events.push("read:"+kind);return args[position++]}
function tagged(){return read("value")}function raw(){return read("register")}function store(n,value){events.push("store:"+wire(value));outputs.push(wire(value))}
try{returned=pool[op]({},tagged,store,null,null,[null,null,null,null,null,raw])}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
function snapshot(object){return Reflect.ownKeys(object).map(function(k){var d=Object.getOwnPropertyDescriptor(object,k),r={key:wire(k),enumerable:d.enumerable,configurable:d.configurable};if("value"in d){r.value=wire(d.value);r.writable=d.writable}else{r.getter=!!d.get;r.setter=!!d.set}return r})}
results.push({opcode:op,mode:mode,events:events,outputs:outputs,error:error,returned:wire(returned),consumed:position,own:snapshot(subject),parent:snapshot(parent),extensible:Object.isExtensible(subject),null_prototype:Object.getPrototypeOf(subject)===null});
}
`

func liveObjectSpecs() map[int][]string {
	specs := map[int][]string{}
	for _, op := range []int{27, 121, 134, 151, 155} {
		modes := []string{"normal", "inherited-data", "inherited-readonly", "inherited-setter", "inherited-getter", "own-accessor", "nonextensible", "own-readonly", "own-locked", "inherited-undefined", "null-prototype", "symbol-key", "getter-throw", "setter-throw"}
		if op != 121 {
			modes = append(modes, "object-key", "key-throws")
		}
		specs[op] = modes
	}
	return specs
}

func liveObjectProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveObjectsHarness, liveObjectSpecs())
}

func emitLiveObjectFixture(input, reference, out string) error {
	return emitLiveObservedHandlerFixture(input, reference, out, "liveobjects-original.json", liveObjectSpecs(), func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original property/membership/delete handlers on ordinary objects, descriptors, prototype accessors, Symbols and coercible keys. Assignment key-coercion edition differences, arrays, Proxies, complete realm builtins and independent application execution remain outside these cases.")
}

var liveObjectInvariantSpecs = map[int][]string{134: {"redefine-locked-value", "redefine-locked-same", "redefine-locked-writable", "redefine-locked-enumerable", "redefine-locked-accessor", "redefine-nan", "redefine-negative-zero", "define-nonextensible", "delete-recreate-order", "ordered-keys", "change-prototype", "prototype-cycle", "prevent-prototype-change", "same-prototype-nonextensible"}}

func liveObjectInvariantProbes(input, reference, out string) error {
	harness := strings.Replace(liveObjectsHarness, `var events=[],outputs=[]`, `var setup=[],events=[],outputs=[]`, 1)
	harness = strings.Replace(harness, `switch(mode){`, `switch(mode){
case "redefine-locked-value":data(subject,key,7,false,false);setup.push(Reflect.defineProperty(subject,key,{value:9}));break;
case "redefine-locked-same":data(subject,key,7,false,false);setup.push(Reflect.defineProperty(subject,key,{value:7}));break;
case "redefine-locked-writable":data(subject,key,7,false,false);setup.push(Reflect.defineProperty(subject,key,{writable:true}));break;
case "redefine-locked-enumerable":data(subject,key,7,false,false);setup.push(Reflect.defineProperty(subject,key,{enumerable:false}));break;
case "redefine-locked-accessor":data(subject,key,7,false,false);setup.push(Reflect.defineProperty(subject,key,{get:getter}));break;
case "redefine-nan":data(subject,key,NaN,false,false);setup.push(Reflect.defineProperty(subject,key,{value:NaN}));break;
case "redefine-negative-zero":data(subject,key,-0,false,false);setup.push(Reflect.defineProperty(subject,key,{value:0}));break;
case "define-nonextensible":Object.preventExtensions(subject);setup.push(Reflect.defineProperty(subject,key,{value:7,writable:true,enumerable:true,configurable:true}));break;
case "delete-recreate-order":data(subject,key,7,true,true);data(subject,"y",9,true,true);setup.push(delete subject.x);data(subject,key,11,true,true);break;
case "ordered-keys":for(var k of ["b","10","2","a","01"])data(subject,k,7,true,true);data(subject,symbol,9,true,true);break;
case "change-prototype":var alternate=Object.create(null);data(alternate,key,13,true,true);setup.push(Reflect.setPrototypeOf(subject,alternate));break;
case "prototype-cycle":data(subject,key,7,true,true);setup.push(Reflect.setPrototypeOf(parent,subject));break;
case "prevent-prototype-change":data(subject,key,7,true,true);Object.preventExtensions(subject);setup.push(Reflect.setPrototypeOf(subject,null));break;
case "same-prototype-nonextensible":data(subject,key,7,true,true);Object.preventExtensions(subject);setup.push(Reflect.setPrototypeOf(subject,parent));break;
`, 1)
	harness = strings.Replace(harness, `consumed:position,own:`, `consumed:position,setup:setup,own:`, 1)
	return liveHandlerProbes(input, reference, out, harness, liveObjectInvariantSpecs)
}

func emitLiveObjectInvariantFixture(input, reference, out string) error {
	return emitLiveObservedHandlerFixture(input, reference, out, "liveobject-invariants-original.json", liveObjectInvariantSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original getter handler on objects after controlled original Reflect descriptor/prototype operations; validates the ordinary object host, not exotic objects, arrays, browser or application integration.")
}
