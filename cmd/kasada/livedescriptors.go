package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

const liveDescriptorsHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
var events=[],outputs=[],target={},position=0,key="x",attributes,subject;
Object.defineProperty(target,"x",{value:7,writable:true,enumerable:true,configurable:true});
function getter(){events.push("target-get:"+(this===target));return 31}
function setter(value){events.push("target-set:"+(this===target)+":"+String(value))}
var descriptor={value:23,writable:true,enumerable:false,configurable:false};
switch(mode){
case "generic":descriptor={enumerable:false};break;
case "data-to-accessor":descriptor={get:getter};break;
case "accessor-to-data":Object.defineProperty(target,"x",{get:getter,set:setter,enumerable:true,configurable:true});descriptor={value:23};break;
case "generic-accessor":Object.defineProperty(target,"x",{get:getter,set:setter,enumerable:true,configurable:true});descriptor={enumerable:false};break;
case "mixed":descriptor={value:23,get:getter};break;
case "invalid-getter":descriptor={get:1};break;
case "invalid-setter":descriptor={set:null};break;
case "undefined-getter":descriptor={get:undefined};break;
case "inherited":descriptor=Object.create({value:23,writable:true});break;
case "value-getter":case "value-throws":descriptor={};Object.defineProperty(descriptor,"value",{get:function(){events.push("descriptor-value:"+(this===attributes));if(mode==="value-throws")throw 53;return 23}});break;
case "boolean-object":descriptor={enumerable:{[Symbol.toPrimitive]:function(){events.push("unexpected-boolean-conversion");throw 53}}};break;
case "readonly-failure":Object.defineProperty(target,"x",{writable:false,configurable:false});descriptor={value:23};break;
case "extra-ignored":Object.defineProperty(descriptor,"other",{get:function(){events.push("unexpected-other");throw 53}});break;
}
attributes=new Proxy(descriptor,{has:function(t,k){events.push("has:"+String(k));if(mode==="has-throws")throw 53;return Reflect.has(t,k)},get:function(t,k,r){events.push("get:"+String(k));return Reflect.get(t,k,r)}});
if(mode==="attributes-primitive")attributes=1;if(mode==="attributes-undefined")attributes=undefined;
if(mode==="key-object"||mode==="key-throws"||mode==="target-primitive")key={[Symbol.toPrimitive]:function(hint){events.push("key:"+hint);if(mode==="key-throws")throw 53;return "x"}};
var error="",returned;
function wire(value){if(value===undefined)return "undefined";if(value===null)return "null";return typeof value+":"+String(value)}
function read(){events.push("read:value");return position++===0?target:"x"}
function store(n,value){events.push("store:"+wire(value));outputs.push(wire(value))}
try{Object.defineProperty(mode==="target-primitive"?7:target,key,attributes);returned=pool[op]({},read,store,null,null,[])}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
var d=Object.getOwnPropertyDescriptor(target,"x"),property={enumerable:d.enumerable,configurable:d.configurable};if("value"in d){property.value=wire(d.value);property.writable=d.writable}else{property.getter=!!d.get;property.setter=!!d.set}
results.push({opcode:op,mode:mode,events:events,outputs:outputs,error:error,returned:wire(returned),consumed:position,property:property});
}
`

var liveDescriptorSpecs = map[int][]string{134: {"data", "generic", "data-to-accessor", "accessor-to-data", "generic-accessor", "mixed", "invalid-getter", "invalid-setter", "undefined-getter", "inherited", "value-getter", "value-throws", "boolean-object", "readonly-failure", "extra-ignored", "has-throws", "attributes-primitive", "attributes-undefined", "key-object", "key-throws", "target-primitive"}}

func liveDescriptorProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveDescriptorsHarness, liveDescriptorSpecs)
}
func emitLiveDescriptorFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "livedescriptors-original.json", liveDescriptorSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original getter handler after native Object.defineProperty with observable descriptor has/get boundaries. Node baseline only; goja/QJS descriptor schedules and errors differ and are retained as separate profiles. Controlled descriptor Proxy does not establish a full Proxy host or complete realm/application execution.")
}
