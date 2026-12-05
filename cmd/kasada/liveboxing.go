package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

const liveBoxingHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){var events=[],outputs=[],input=[],consumed=0,state={R:[1,{},"old"]},error="",returned,after;
function wire(v){if(v===null)return {kind:"null"};var kind=typeof v;if(kind==="number"){if(v!==v)return {kind:kind,special:"nan"};var a=new ArrayBuffer(8),d=new DataView(a),bits="";d.setFloat64(0,v,false);for(var i=0;i<8;i++)bits+=d.getUint8(i).toString(16).padStart(2,"0");return {kind:kind,bits:bits}}if(kind==="string"){var units=[];for(var i=0;i<v.length;i++)units.push(v.charCodeAt(i));return {kind:kind,units:units}}if(kind==="boolean")return {kind:kind,boolean:v};return {kind:kind}}
function key(){return {[Symbol.toPrimitive]:function(hint){events.push("key:"+hint);return "field"}}}
if(op===167){var receiver={},target,args=[];
switch(mode){
case "boolean-empty":target=Boolean;break;case "boolean-zero":target=Boolean;args=[-0];break;case "boolean-object":target=Boolean;args=[{valueOf:function(){events.push("unexpected-conversion");throw 53}}];break;
case "number-empty":target=Number;break;case "number-minus-zero":target=Number;args=[-0];break;case "number-text":target=Number;args=["0x2a"];break;case "number-bad":target=Number;args=["bad"];break;case "number-symbol":target=Number;args=[Symbol("tag")];break;case "number-object":target=Number;args=[{valueOf:function(){events.push("valueOf");return "7"}}];break;
case "string-empty":target=String;break;case "string-number":target=String;args=[1e21];break;case "string-symbol":target=String;args=[Symbol("tag")];break;case "string-object":target=String;args=[{toString:function(){events.push("toString");return "text"}}];break;
case "boxed-boolean":target=Boolean.prototype.valueOf;receiver=new Boolean(false);break;case "boxed-number":target=Number.prototype.valueOf;receiver=new Number(-0);break;case "boxed-string":target=String.prototype.valueOf;receiver=new String("😀");break;case "boxed-symbol":target=Symbol.prototype.valueOf;receiver=Object(Symbol("tag"));break;
case "prototype-boolean":target=Boolean.prototype.valueOf;receiver=Boolean.prototype;break;case "prototype-number":target=Number.prototype.valueOf;receiver=Number.prototype;break;case "prototype-string":target=String.prototype.valueOf;receiver=String.prototype;break;case "prototype-symbol":target=Symbol.prototype.valueOf;receiver=Symbol.prototype;break;
case "valueOf-wrong":target=Number.prototype.valueOf;receiver=new Boolean(true);break;case "boolean-toString":target=Boolean.prototype.toString;receiver=new Boolean(false);break;case "number-toString":target=Number.prototype.toString;receiver=-0;break;case "number-radix-error":target=Number.prototype.toString;receiver=7;args=[1];break;case "string-toString":target=String.prototype.toString;receiver=new String("😀");break;
case "fromCharCode":target=String.fromCharCode;args=[0x1d83d,0xde00,-1,65.9];break;
case "hasOwn-primitive":target=Object.prototype.hasOwnProperty;receiver="😀";args=["1"];break;
case "hasOwn-null-key":target=Object.prototype.hasOwnProperty;receiver=null;args=[key()];break;
}
input=[receiver,target,args];
}else if(op===134){var value="😀",property="length";
switch(mode){case "string-0":property=0;break;case "string-1":property=1;break;case "string-outside":property=2;break;case "number-missing":value=7;property="field";break;case "null-key":value=null;property=key();break;case "undefined-key":value=undefined;property=key();break;case "symbol-description":value=Symbol("tag");property="description";break;
case "number-getter":value=7;property="field";Object.defineProperty(Number.prototype,"field",{configurable:true,get:function(){"use strict";events.push("get:"+typeof this);return this+1}});break;
case "string-getter":property="field";Object.defineProperty(String.prototype,"field",{configurable:true,get:function(){"use strict";events.push("get:"+typeof this);return this}});break;
case "boolean-getter":value=true;property="field";Object.defineProperty(Boolean.prototype,"field",{configurable:true,get:function(){"use strict";events.push("get:"+typeof this);return this}});break;
}
input=[value,property];
}else{var value=7,property="field";
switch(mode){case "string-index":value="😀";property=0;break;case "null-key":value=null;property=key();break;case "boolean-setter":value=true;Object.defineProperty(Boolean.prototype,"field",{configurable:true,set:function(v){"use strict";events.push("set:"+typeof this+":"+v)}});break;case "symbol-setter":value=Symbol("tag");Object.defineProperty(Symbol.prototype,"field",{configurable:true,set:function(v){"use strict";events.push("set:"+typeof this+":"+v)}});break;
}input=[value,property,9];
}
try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(n,v){events.push("store");outputs.push(wire(v))},null,null,[null,null,null,null,"metadata"]);if(op===167)returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}
if(op===121&&value!==null&&value!==undefined)after=wire(value[property]);
delete Number.prototype.field;delete String.prototype.field;delete Boolean.prototype.field;delete Symbol.prototype.field;
var result={opcode:op,mode:mode,events:events,outputs:outputs,consumed:consumed,result:wire(returned),error:error};if(op===121&&after!==undefined)result.after=after;results.push(result);
}
`

var liveBoxingSpecs = map[int][]string{
	167: {"boolean-empty", "boolean-zero", "boolean-object", "number-empty", "number-minus-zero", "number-text", "number-bad", "number-symbol", "number-object", "string-empty", "string-number", "string-symbol", "string-object", "boxed-boolean", "boxed-number", "boxed-string", "boxed-symbol", "prototype-boolean", "prototype-number", "prototype-string", "prototype-symbol", "valueOf-wrong", "boolean-toString", "number-toString", "number-radix-error", "string-toString", "fromCharCode", "hasOwn-primitive", "hasOwn-null-key"},
	134: {"string-length", "string-0", "string-1", "string-outside", "number-missing", "null-key", "undefined-key", "symbol-description", "number-getter", "string-getter", "boolean-getter"},
	121: {"number-plain", "string-index", "null-key", "boolean-setter", "symbol-setter"},
}

func liveBoxingProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveBoxingHarness, liveBoxingSpecs)
}
func emitLiveBoxingFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "liveboxing-original.json", liveBoxingSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original native constructors/prototype methods and generated property/apply handlers. Explicit Node baseline; all other profiles retained. NaN results are observed using SameValue rather than payload bits; other numbers retain binary64 bits and strings retain UTF-16 units. Controlled realm cases, not full SDK/header execution.")
}
