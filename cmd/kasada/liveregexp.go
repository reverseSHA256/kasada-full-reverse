package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

const liveRegExpHarness = `(function(){var pool={},results=[],s=globalThis;
function runCase(op,mode){var events=[],outputs=[],consumed=0,state={R:[1,{},"old"]},error="",returned,rx,input,repeat=1;
function wire(v){if(v===null)return {kind:"null"};var kind=typeof v;if(kind==="string"){var units=[];for(var i=0;i<v.length;i++)units.push(v.charCodeAt(i));return {kind:kind,units:units}}if(kind==="number")return {kind:kind,value:v};if(kind==="boolean")return {kind:kind,value:v};return {kind:kind}}
function describe(v){if(!Array.isArray(v))return wire(v);var result={kind:"array",values:[]};for(var i=0;i<v.length;i++){var d=Object.getOwnPropertyDescriptor(v,String(i));result.values.push(d&&"value"in d?Array.isArray(d.value)?describe(d.value):wire(d.value):{kind:"hole"})}for(var k of ["index","input","groups","indices"]){var d=Object.getOwnPropertyDescriptor(v,k);if(d&&"value"in d){if(k==="groups"&&d.value!==undefined){var named={};for(var name of Object.keys(d.value))named[name]=wire(d.value[name]);result[k]=named}else result[k]=Array.isArray(d.value)?describe(d.value):wire(d.value)}}return result}
function conversion(label,value){return {[Symbol.toPrimitive]:function(hint){events.push(label+":"+hint);return value}}}
if(op===122){var pattern="a",flags="";
switch(mode){case "construct-empty":pattern=undefined;flags=undefined;break;case "construct-source":pattern="a/b\n";flags="ig";break;case "construct-unicode":pattern="😀";flags="u";break;case "construct-invalid-pattern":pattern="[";break;case "construct-duplicate-flags":flags="gg";break;case "construct-invalid-flags":flags="z";break;case "construct-symbol":pattern=Symbol("pattern");break;case "construct-coercion":pattern=conversion("pattern","a");flags=conversion("flags","g");break;case "construct-flags-throw":pattern="[";flags={[Symbol.toPrimitive]:function(hint){events.push("flags:"+hint);throw 53}};break;case "construct-clone":pattern=/a/gi;pattern.lastIndex=5;flags=undefined;break;case "construct-clone-flags":pattern=/a/gi;flags="m";break;case "construct-custom-match":pattern={[Symbol.match]:true,get source(){events.push("source:get");return "a"},get flags(){events.push("flags:get");return "g"}};flags=undefined;break;
}input=[pattern,flags];
}else{var receiver="abc abc",target=String.prototype.replace,args=["bc","X"];
switch(mode){case "replace-simple":break;case "replace-no-match":args=["z","X"];break;case "replace-empty-search":args=["","X"];break;case "replace-tokens":args=["bc","[$$][$&][$\x60][$'][$1][$01]"];break;case "replace-surrogate":receiver="😀";args=["\ud83d","X"];break;case "replace-undefined":receiver="a undefined b";args=[undefined,undefined];break;case "replace-symbol":args=["z",Symbol("replacement")];break;case "replace-no-match-coercion":args=["z",conversion("replacement","X")];break;case "replace-receiver-object":receiver=conversion("receiver","abc");break;case "replace-search-object":args=[conversion("search","bc"),"X"];break;
case "replace-function":args=["bc",function(){"use strict";events.push("callback:"+typeof this);events.push({args:Array.prototype.map.call(arguments,wire)});return conversion("callback-result","X")}];break;
case "replace-function-throws":args=["bc",function(){"use strict";events.push("callback:"+typeof this);throw 53}];break;
case "replace-symbol-hook":receiver=conversion("receiver","abc");var search={[Symbol.replace]:function(text,replacement){"use strict";events.push("hook:"+(this===search)+":"+(text===receiver));return 73}};args=[search,"X"];break;
case "replace-symbol-getter":var search={get [Symbol.replace](){events.push("hook:get");return function(){"use strict";events.push("hook:invoke");return "custom"}}};args=[search,"X"];break;
case "replace-invalid-hook":args=[{get [Symbol.replace](){events.push("hook:get");return 7}},"X"];break;
case "replace-null-receiver":receiver=null;args=[{get [Symbol.replace](){events.push("unexpected-hook:get");throw 53}},"X"];break;
case "replace-regex-first":receiver="ab ab";rx=/b/;args=[rx,"X"];break;
case "replace-regex-global":receiver="ab ab";rx=/b/g;args=[rx,"X"];break;
case "replace-regex-captures":receiver="a ab";rx=/(a)(b)?/g;args=[rx,"$2:$1:$&:$$"];break;
case "replace-regex-named":receiver="a ab";rx=/(?<name>a)(b)?/g;args=[rx,"$<name>:$2"];break;
case "replace-regex-zero":receiver="😀";rx=/(?:)/g;args=[rx,"-"];break;
case "replace-regex-unicode-zero":receiver="😀";rx=/(?:)/gu;args=[rx,"-"];break;
case "replace-regex-function":receiver="a ab";rx=/(a)(b)?/g;args=[rx,function(){"use strict";events.push("callback:"+typeof this);events.push({args:Array.prototype.map.call(arguments,wire)});return "X"}];break;
default:rx=/a/;receiver=rx;target=RegExp.prototype.test;args=["a"];
switch(mode){case "test-empty":rx=/^$/;args=[""];break;case "test-nonempty":rx=/^$/;args=["abc"];break;case "test-multiline":rx=/^b/m;args=["a\nb"];break;case "test-dot-line":rx=/./;args=["\r"];break;case "test-dotall":rx=/./s;args=["\r"];break;case "test-ignorecase":rx=/a/i;args=["A"];break;case "test-global-repeat":rx=/a/g;repeat=3;break;case "test-sticky-pass":rx=/a/y;rx.lastIndex=1;args=["ba"];break;case "test-sticky-fail":rx=/a/y;args=["ba"];break;case "test-global-past-end":rx=/a/g;rx.lastIndex=9;break;
case "test-lastIndex-object":rx.lastIndex={valueOf:function(){events.push("index:convert");return 8}};break;case "test-lastIndex-throws":rx.lastIndex={valueOf:function(){events.push("index:convert");throw 53}};break;case "test-readonly-index":rx=/a/g;Object.defineProperty(rx,"lastIndex",{writable:false});break;
case "test-exec-override":rx={exec:function(text){events.push("exec:"+text);return {}}};break;case "test-exec-null":rx.exec=function(text){events.push("exec:"+text);return null};break;case "test-exec-primitive":rx.exec=function(text){events.push("exec:"+text);return 7};break;case "test-generic-invalid":rx={exec:7};args=[conversion("input","a")];break;case "test-input-coercion":args=[conversion("input","a")];break;
case "exec-captures":rx=/(a)(b)?/;args=["a"];target=RegExp.prototype.exec;break;case "exec-named-indices":rx=new RegExp("(?<name>a)(b)?","dg");args=["a"];target=RegExp.prototype.exec;break;case "exec-dot-astral":rx=/./;args=["😀"];target=RegExp.prototype.exec;break;case "exec-dot-unicode":rx=/./u;args=["😀"];target=RegExp.prototype.exec;break;case "exec-mid-surrogate":rx=/./uy;rx.lastIndex=1;args=["😀"];target=RegExp.prototype.exec;break;case "exec-backreference":rx=/(a)\1/;args=["aa"];target=RegExp.prototype.exec;break;case "exec-lookbehind":rx=/(?<=a)b/;args=["ab"];target=RegExp.prototype.exec;break;
}receiver=rx;
}
input=[receiver,target,args];
}
var observations=[];
for(var attempt=0;attempt<repeat;attempt++){var cursor=0;try{pool[op](state,function(){events.push("read:value");consumed++;return input[cursor++]},function(n,value){events.push("store");outputs.push(wire(value));returned=value},null,null,[null,null,null,null,"metadata"]);if(op===167)returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e);break}if(op===167)observations.push(describe(returned))}
var result={opcode:op,mode:mode,events:events,outputs:outputs,consumed:consumed,error:error,result:op===122?wire(returned):observations};if(op===122&&returned!==undefined)result.regexp={source:wire(returned.source),flags:wire(returned.flags),lastIndex:wire(returned.lastIndex)};if(rx!==undefined)result.lastIndex=wire(rx.lastIndex);results.push(result);
}
function run(op,mode){try{runCase(op,mode)}catch(e){results.push({opcode:op,mode:mode,setup_error:e&&e.name?"error:"+e.name:typeof e+":"+String(e)})}}
`

var liveRegExpSpecs = map[int][]string{
	122: {"construct-empty", "construct-source", "construct-unicode", "construct-invalid-pattern", "construct-duplicate-flags", "construct-invalid-flags", "construct-symbol", "construct-coercion", "construct-flags-throw", "construct-clone", "construct-clone-flags", "construct-custom-match"},
	167: {"replace-simple", "replace-no-match", "replace-empty-search", "replace-tokens", "replace-surrogate", "replace-undefined", "replace-symbol", "replace-no-match-coercion", "replace-receiver-object", "replace-search-object", "replace-function", "replace-function-throws", "replace-symbol-hook", "replace-symbol-getter", "replace-invalid-hook", "replace-null-receiver", "replace-regex-first", "replace-regex-global", "replace-regex-captures", "replace-regex-named", "replace-regex-zero", "replace-regex-unicode-zero", "replace-regex-function", "test-empty", "test-nonempty", "test-multiline", "test-dot-line", "test-dotall", "test-ignorecase", "test-global-repeat", "test-sticky-pass", "test-sticky-fail", "test-global-past-end", "test-lastIndex-object", "test-lastIndex-throws", "test-readonly-index", "test-exec-override", "test-exec-null", "test-exec-primitive", "test-generic-invalid", "test-input-coercion", "exec-captures", "exec-named-indices", "exec-dot-astral", "exec-dot-unicode", "exec-mid-surrogate", "exec-backreference", "exec-lookbehind"},
}

func liveRegExpProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveRegExpHarness, liveRegExpSpecs)
}
func emitLiveRegExpFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "liveregexp-original.json", liveRegExpSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original RegExp construction and native String.replace/RegExp.test/exec through original handlers. Node baseline; entire other-runtime profiles retained. UTF-16, substitution/capture data and observable coercion/callback order remain explicit. Synthetic inputs, not browser/SDK/header completion or full exotic/Unicode-set regex coverage.")
}
