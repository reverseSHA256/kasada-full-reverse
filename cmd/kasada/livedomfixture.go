package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Declared fingerprint DOM fixture. The surface was discovered by running the
// ORIGINAL program under a logging Proxy host (evidence/2026-10-17/async-discovery/):
// canvas 2D (font/measureText/path/getImageData), WebGL2
// (getExtension/getParameter), a standalone iframe, an input element,
// body.appendChild and a Worker probe. This file supplies that surface to both
// the original Node oracle (rendered to JS) and the Go host from one table, so
// the two sides observe identical values.
//
// These are declared synthetic objects, not a browser, a DOM implementation or
// a real device. Nothing here is a captured fingerprint: every value is a
// constant in this file or a pure function of the SDK's own input.

// domGLStrings and domGLNumbers are the declared WebGL parameter answers.
var domGLStrings = map[int]string{
	37445: "Google Inc. (Apple)",
	// MEASURED on this machine in real Chrome 155. It said "Apple M1" before,
	// which contradicted every other measured value in the fixture: the canvas
	// pixels, the font table, the 0.216 MP3 duration, the 199 speech voices and
	// the keyboard layout all come from THIS machine, which reports 15 logical
	// cores. No Apple M1 has 15 cores. An internally inconsistent hardware
	// story is exactly what a fingerprint check looks for.
	37446: "ANGLE (Apple, ANGLE Metal Renderer: Apple M5 Pro, Unspecified Version)",
	7936:  "WebKit",
	7937:  "WebKit WebGL",
	7938:  "WebGL 2.0 (OpenGL ES 3.0 Chromium)",
	35724: "WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)",
}

var domGLNumbers = map[int]float64{
	3379:  16384,
	34930: 16,
	3386:  16384,
	34076: 16384,
	36203: 16384,
	34024: 16384,
	35661: 32,
	35660: 16,
	34921: 16,
	36063: 8,
}

// domConsoleMethods is the declared console: each method records the call
// and its argument count and returns undefined. Nothing is printed and no
// argument is inspected, so getters on logged objects never run (as in a
// browser with developer tools closed).
var domConsoleMethods = []string{"log", "debug", "info", "warn", "error", "table", "dir", "dirxml", "trace", "clear", "group", "groupCollapsed", "groupEnd", "time", "timeEnd", "timeLog", "count", "countReset", "assert", "profile", "profileEnd"}

// Host tree metadata is separate from script-visible parentNode properties.
// Same-origin realms share node identities, so contains can accept a node
// from either realm without invoking a JavaScript parentNode getter.
var liveDOMParents = map[vm.LiveObject]vm.LiveObject{}

func jsStringArray(items []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q", item)
	}
	b.WriteByte(']')
	return b.String()
}

// domFontWidth is the declared measureText width: a pure function of the text
// and the current font string, identical in Node and Go. Not a real metric.
func domFontWidth(text, font string) float64 {
	h := uint32(2166136261)
	for _, u := range vm.UTF16Units(text + "|" + font) {
		h = (h ^ uint32(u)) * 16777619
	}
	return float64(h%100000) / 1000
}

// domImageByte is the declared getImageData payload: a pure function of the
// pixel index, identical on both sides.
func domImageByte(i int) byte { return byte((i*7 + 13) & 255) }

func domGLKeys[T any](m map[int]T) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

// bootstrapDOMFixtureJS renders the fixture for the original Node oracle from
// the same tables the Go host installs.
func bootstrapDOMFixtureJS() string {
	var b strings.Builder
	b.WriteString(`(function(){
var glStrings={},glNumbers={};`)
	for _, k := range domGLKeys(domGLStrings) {
		fmt.Fprintf(&b, "glStrings[%d]=%q;", k, domGLStrings[k])
	}
	for _, k := range domGLKeys(domGLNumbers) {
		fmt.Fprintf(&b, "glNumbers[%d]=%v;", k, domGLNumbers[k])
	}
	// GL_CONSTANTS: the same name->number table the Go host installs, so both
	// hosts expose every measured parameter under its spec name rather than
	// only the original five (livegldata_names.go).
	b.WriteString("var GL_CONSTANTS={")
	for _, k := range liveGLSortedConstantKeys() {
		fmt.Fprintf(&b, "%s:%d,", liveGLConstantNames[k], k)
	}
	b.WriteString("};")
	fmt.Fprintf(&b, "var domConsoleMethods=%s;", jsStringArray(domConsoleMethods))
	// CSSStyleDeclaration own names, captured from Chrome: the hsk check filters
	// them with /^font/ and treats an empty result as a bot signal.
	fmt.Fprintf(&b, "var domStyleKeys=%s;", jsStringArray(chromeStyleKeys))
	b.WriteString(`
function fontWidth(text,font){var s=text+"|"+font,h=2166136261;for(var i=0;i<s.length;i++){h=Math.imul(h^s.charCodeAt(i),16777619)>>>0}return (h%100000)/1000}
function imageByte(i){return (i*7+13)&255}
function rec(api,args){hostEvents.push({api:api,args:args||[]})}
function domStyle(){var s={};for(var i=0;i<domStyleKeys.length;i++)s[domStyleKeys[i]]="";return s}
function domAnimation(){var a=ANIMATION_FIELDS;a.finished=Promise.resolve(a);a.ready=Promise.resolve(a);return a}
function el(tag){
	var e={tagName:tag.toUpperCase(),style:domStyle(),children:[],parentNode:null,id:"",className:""};
	e.setAttribute=function(n,v){rec(tag+".setAttribute",[wire(String(n)),wire(String(v))]);e[n]=v};
	e.getAttribute=function(n){return n in e?String(e[n]):null};
	e.appendChild=function(c){rec(tag+".appendChild",[]);e.children.push(c);c.parentNode=e;return c};
	e.contains=function(c){rec(tag+".contains",[]);for(;c;c=c.parentNode)if(c===this)return true;return false};
	e.removeChild=function(c){rec(tag+".removeChild",[]);var i=e.children.indexOf(c);if(i>=0)e.children.splice(i,1);c.parentNode=null;return c};
	e.remove=function(){rec(tag+".remove",[]);if(e.parentNode)e.parentNode.removeChild(e)};
	// Web Animations. Element.prototype.animate is enumerable, writable,
	// configurable and length 1 in Chrome; the returned Animation carries the
	// captured values (playState "running", currentTime 0, startTime null,
	// playbackRate 1, id "", pending true, replaceState "active").
	e.animate=function(keyframes,options){rec(tag+".animate",[wire(typeof keyframes),wire(typeof options)]);return domAnimation()};
	e.getAnimations=function(){rec(tag+".getAnimations",[]);return []};
	["clientWidth","clientHeight","offsetWidth","offsetHeight"].forEach(function(n){
	 Object.defineProperty(e,n,{enumerable:true,configurable:true,get:function(){
	  var st=e.style||{},k=[tag,e.type||"",st.fontSize||"",st.all||"",st.cssText||"",e.innerText||"",e.value||""].join("|");
	  var row=GEOMETRY_TABLE[k];if(row===undefined)return undefined;
	  return n==="clientWidth"?row[0]:n==="clientHeight"?row[1]:n==="offsetWidth"?row[2]:row[3]}})});
	e.getBoundingClientRect=function(){rec(tag+".getBoundingClientRect",[]);return {x:0,y:0,top:0,left:0,right:0,bottom:0,width:0,height:0}};
	e.getClientRects=function(){rec(tag+".getClientRects",[]);return []};
	e.addEventListener=function(t){rec(tag+".addEventListener",[wire(String(t))])};
	e.removeEventListener=function(t){rec(tag+".removeEventListener",[wire(String(t))])};
	return e;
}
function context2d(canvas){
	var c={font:"10px sans-serif",fillStyle:"#000",strokeStyle:"#000",textBaseline:"alphabetic",globalCompositeOperation:"source-over",canvas:canvas};
	["beginPath","moveTo","lineTo","stroke","fill","closePath","save","restore","translate","scale","rotate","transform","setTransform","quadraticCurveTo","bezierCurveTo","arc","rect","fillRect","clearRect","strokeRect","fillText","strokeText"].forEach(function(n){c[n]=function(){rec("ctx2d."+n,[]);return undefined}});
	c.measureText=function(text){var w=fontWidth(String(text),String(c.font));rec("ctx2d.measureText",[wire(String(text)),wire(String(c.font)),wire(w)]);return {width:w,actualBoundingBoxLeft:0,actualBoundingBoxRight:w,fontBoundingBoxAscent:8,fontBoundingBoxDescent:2}};
	c.getImageData=function(x,y,w,h){var n=Math.max(0,(w|0))*Math.max(0,(h|0))*4;rec("ctx2d.getImageData",[wire(x),wire(y),wire(w),wire(h),wire(n)]);
	 // Measured pixels when this size was captured; the ramp only as a visible
	 // fallback, matching the Go side exactly.
	 var key=(w|0)+"x"+(h|0),m=CANVAS_MEASURED[key],a;
	 if(m!==undefined){a=new Uint8Array(n);for(var i=0;i<n;i++)a[i]=m.charCodeAt(i)&255}
	 else {rec("ctx2d.getImageData_unmeasured",[wire(key)]);a=new Uint8Array(n);for(var i=0;i<n;i++)a[i]=imageByte(i)}
	 return {width:w|0,height:h|0,data:a}};
	c.createLinearGradient=function(){rec("ctx2d.createLinearGradient",[]);return {addColorStop:function(){}}};
	c.isPointInPath=function(){rec("ctx2d.isPointInPath",[]);return false};
	return c;
}
function contextGL(canvas,kind){
	var g={canvas:canvas,drawingBufferWidth:canvas.width,drawingBufferHeight:canvas.height};
	g.getParameter=function(p){var k=Number(p);var v=k in glStrings?glStrings[k]:(k in glNumbers?glNumbers[k]:null);rec("gl.getParameter",[wire(k),wire(v)]);return v};
	g.getExtension=function(n){var s=String(n);rec("gl.getExtension",[wire(s)]);if(s==="WEBGL_debug_renderer_info")return {UNMASKED_VENDOR_WEBGL:37445,UNMASKED_RENDERER_WEBGL:37446};return null};
	g.getSupportedExtensions=function(){rec("gl.getSupportedExtensions",[]);return ["WEBGL_debug_renderer_info"]};
	g.getContextAttributes=function(){rec("gl.getContextAttributes",[]);return {alpha:true,antialias:true,depth:true,stencil:false}};
	["createShader","createProgram","createBuffer","bindBuffer","bufferData","shaderSource","compileShader","attachShader","linkProgram","useProgram","viewport","clear","clearColor","drawArrays","enable","disable","getShaderPrecisionFormat"].forEach(function(n){g[n]=function(){rec("gl."+n,[]);return null}});
	Object.assign(g,GL_CONSTANTS);
	return g;
}
var fixtureScript=el("script");fixtureScript.src=FP_SCRIPT_SRC;fixtureScript.text="";fixtureScript.innerHTML="";
function createElement(tag){
	var name=String(tag).toLowerCase();rec("document.createElement",[wire(name)]);
	var e=el(name);
	if(name==="div"){
		Object.defineProperty(e,"innerHTML",{enumerable:true,configurable:true,set:function(value){rec("div.innerHTML",[wire(String(value))]);var f=createElement("iframe");e.children=[f];f.parentNode=e},get:function(){return ""}});
	}
	if(name==="iframe"){
		e.src="";
		Object.defineProperty(e,"contentWindow",{enumerable:true,configurable:true,get:function(){rec("iframe.contentWindow",[]);return e.parentNode||attached?cleanWindow:null}});
		Object.defineProperty(e,"contentDocument",{enumerable:true,configurable:true,get:function(){rec("iframe.contentDocument",[]);return null}});
	}
	if(name==="canvas"){
		e.width=300;e.height=150;
		e.getContext=function(kind){var k=String(kind);rec("canvas.getContext",[wire(k),wire(e.width),wire(e.height)]);if(k==="2d")return context2d(e);if(k==="webgl"||k==="webgl2"||k==="experimental-webgl")return contextGL(e,k);return null};
		e.toDataURL=function(){rec("canvas.toDataURL",[]);return "data:image/png;base64,"+"A".repeat(32)};
		e.toBlob=function(cb){rec("canvas.toBlob",[]);if(typeof cb==="function")cb(new Blob([""],{type:"image/png"}))};
	}
	if(name==="input"){e.type="text";e.value="";e.checked=false;e.placeholder="";e.disabled=false;e.readOnly=false;e.maxLength=524288;e.size=20;e.selectionStart=0;e.selectionEnd=0}
	// video/audio INHERIT canPlayType from HTMLMediaElement.prototype, which
	// the media fixture installs. They used to get an own copy here whose
	// hardcoded answers contradicted the real-Chrome table (it returned
	// "probably" for video/mp4 where Chrome returns "maybe") and which broke
	// the video.canPlayType === audio.canPlayType identity. See the Go side.
	if(name==="video"||name==="audio"){if(typeof HTMLMediaElement!=="undefined")Object.setPrototypeOf(e,HTMLMediaElement.prototype)}
	return e;
}
// MEASURED in Chrome 152: document.hasStorageAccess() resolves true.
// window.clientInformation is installed next to navigator, in livebrowserproto.
var documentFixture={hasStorageAccess:function(){rec("document.hasStorageAccess",[]);return Promise.resolve(true)},requestStorageAccess:function(){rec("document.requestStorageAccess",[]);return Promise.resolve(undefined)},
 documentElement:el("html"),head:el("head"),body:el("body"),createElement:createElement,
	getElementsByTagName:function(t){var s=String(t).toLowerCase();rec("document.getElementsByTagName",[wire(s)]);return s==="script"?[fixtureScript]:[]},
	querySelector:function(s){rec("document.querySelector",[wire(String(s))]);return null},
	querySelectorAll:function(s){rec("document.querySelectorAll",[wire(String(s))]);return []},
	getElementById:function(s){rec("document.getElementById",[wire(String(s))]);return null},
	createEvent:function(t){rec("document.createEvent",[wire(String(t))]);return {initEvent:function(){},type:String(t)}},
	createTextNode:function(v){rec("document.createTextNode",[]);return {nodeValue:String(v)}},
	addEventListener:function(t){rec("document.addEventListener",[wire(String(t))])},
	removeEventListener:function(t){rec("document.removeEventListener",[wire(String(t))])},
	readyState:"complete",hidden:false,visibilityState:"visible",referrer:"",cookie:FP_COOKIE,title:"",characterSet:"UTF-8",compatMode:"CSS1Compat",contentType:"text/html",
	// The program runs new URL(scriptSrc, document.baseURI) and then tests the
	// result; an undefined baseURI made that read throw.
	baseURI:FP_PAGE_URL,URL:FP_PAGE_URL,documentURI:FP_PAGE_URL};
documentFixture.documentElement.appendChild(documentFixture.head);
documentFixture.documentElement.appendChild(documentFixture.body);
Object.defineProperty(globalThis,"document",{value:documentFixture,writable:true,enumerable:true,configurable:true});
Object.defineProperty(globalThis,"getComputedStyle",{value:function(e){rec("getComputedStyle",[]);
 var ck="";if(e){var st=e.style||{};ck=[(e.tagName||"").toLowerCase(),e.type||"",st.fontSize||"",st.all||"",st.cssText||"",e.innerText||"",e.value||""].join("|")}
 var crow=COMPUTED_TABLE[ck];
 var sc=SYSTEM_COLORS,rc=(e&&e.style&&sc[e.style.color])||"";
 var s={getPropertyValue:function(n){if(n==="color"&&rc)return rc;if(crow&&crow[n]!==undefined)return crow[n];rec("getComputedStyle.unmeasured",[wire(String(n))]);return ""},length:0,display:"block",visibility:"visible",position:"static",fontFamily:"sans-serif",fontSize:"16px",width:"0px",height:"0px",color:rc||"rgb(0, 0, 0)"};return s},writable:true,enumerable:true,configurable:true});
var consoleFixture={};domConsoleMethods.forEach(function(n){consoleFixture[n]=function(){rec("console."+n,[wire(arguments.length)])}});Object.defineProperty(globalThis,"console",{value:consoleFixture,writable:true,enumerable:false,configurable:true});
// requestIdleCallback / cancelIdleCallback, measured in Chrome 152: returns a
// number, and the callback receives an IdleDeadline with didTimeout false and
// timeRemaining() 50 on an idle page. A stub that recorded the call and never
// invoked the callback left the global-inventory field pending forever.
var idleHandle=0,idleCancelled={};
Object.defineProperty(globalThis,"requestIdleCallback",{value:function requestIdleCallback(cb,opts){
 idleHandle+=1;var h=idleHandle;
 rec("window.requestIdleCallback",[wire(typeof cb),wire(opts&&opts.timeout!==undefined?Number(opts.timeout):null)]);
 setTimeout(function(){if(idleCancelled[h])return;rec("idle.deadline",[wire(IDLE_REMAINING)]);
  if(typeof cb==="function")cb({didTimeout:IDLE_DIDTIMEOUT,timeRemaining:function(){return IDLE_REMAINING}})},0);
 return h},writable:true,enumerable:true,configurable:true});
Object.defineProperty(globalThis,"cancelIdleCallback",{value:function cancelIdleCallback(h){
 rec("window.cancelIdleCallback",[wire(Number(h))]);idleCancelled[Number(h)]=true},
 writable:true,enumerable:true,configurable:true});
// FontFace, measured in Chrome 152 on macOS: load() returns a Promise that
// resolves with the FontFace itself for a locally installed family and rejects
// with a NetworkError DOMException otherwise; status goes unloaded ->
// loaded/error. The program uses resolve/reject as its font-presence signal.
// FONT_PRESENT is rendered from the same Go table the Go fixture reads.
var fontPresent=FONT_PRESENT;
function cssFamily(n){return /^[^ \t\n\r\f"'\\]+$/.test(n)?n:'"'+String(n).split('"').join('\\"')+'"'}
Object.defineProperty(globalThis,"FontFace",{value:function FontFace(family,source){
 rec("window.FontFace",[wire(String(family))]);
 var fam=String(family),st="unloaded",self=this;
 Object.defineProperty(this,"family",{enumerable:false,configurable:true,get:function(){return cssFamily(fam)}});
 Object.defineProperty(this,"status",{enumerable:false,configurable:true,get:function(){return st}});
 Object.defineProperty(this,"load",{enumerable:false,configurable:true,writable:true,value:function(){
  rec("fontFace.load",[wire(fam)]);
  if(fontPresent[fam]){st="loaded";return Promise.resolve(self)}
  st="error";
  var e=new Error(FONT_ERR_MSG);e.name=FONT_ERR_NAME;
  return Promise.reject(e)}});
 Object.defineProperty(this,"loaded",{enumerable:false,configurable:true,get:function(){return self.load()}})},
 writable:true,enumerable:false,configurable:true});
// DataTransfer, measured in Chrome 152: dt.items is a DataTransferItemList
// whose add(file) returns a DataTransferItem {kind:"file",type:file.type} and
// grows both items.length and files.length; dt.files[0] is the File itself with
// name, type and size preserved. The program uses this to read a File's name
// back as a sandbox probe, so a stub returning undefined broke the field.
function dtItemList(){var l=[];var L={};
 Object.defineProperty(L,"length",{enumerable:false,configurable:true,get:function(){return l.length}});
 Object.defineProperty(L,"add",{enumerable:false,configurable:true,writable:true,value:function(f){rec("dataTransfer.items.add",[wire(f&&typeof f)]);if(f===undefined||f===null)return null;l.push(f);var it={kind:"file",type:(f&&f.type)||""};Object.defineProperty(L,String(l.length-1),{enumerable:true,configurable:true,writable:true,value:it});return it}});
 Object.defineProperty(L,"remove",{enumerable:false,configurable:true,writable:true,value:function(i){rec("dataTransfer.items.remove",[wire(i)]);l.splice(Number(i),1)}});
 Object.defineProperty(L,"clear",{enumerable:false,configurable:true,writable:true,value:function(){rec("dataTransfer.items.clear",[]);l.length=0}});
 L.__list=l;return L}
Object.defineProperty(globalThis,"DataTransfer",{value:function DataTransfer(){rec("window.DataTransfer",[]);var items=dtItemList();
 Object.defineProperty(this,"items",{enumerable:false,configurable:true,get:function(){return items}});
 Object.defineProperty(this,"files",{enumerable:false,configurable:true,get:function(){var l=items.__list;var F={};
  Object.defineProperty(F,"length",{enumerable:false,configurable:true,get:function(){return l.length}});
  Object.defineProperty(F,"item",{enumerable:false,configurable:true,writable:true,value:function(i){return l[Number(i)]||null}});
  for(var i=0;i<l.length;i++)Object.defineProperty(F,String(i),{enumerable:true,configurable:true,writable:true,value:l[i]});
  return F}});
 Object.defineProperty(this,"types",{enumerable:false,configurable:true,get:function(){return []}});
 Object.defineProperty(this,"dropEffect",{enumerable:false,configurable:true,writable:true,value:"none"});
 Object.defineProperty(this,"effectAllowed",{enumerable:false,configurable:true,writable:true,value:"uninitialized"});
 ["clearData","setData","setDragImage"].forEach(function(n){Object.defineProperty(this,n,{enumerable:false,configurable:true,writable:true,value:function(){rec("dataTransfer."+n,[])}})},this);
 Object.defineProperty(this,"getData",{enumerable:false,configurable:true,writable:true,value:function(){rec("dataTransfer.getData",[]);return ""}})},writable:true,enumerable:false,configurable:true});
Object.defineProperty(globalThis,"Worker",{value:function Worker(url){rec("Worker",[wire(String(url))]);this.onmessage=null;this.onerror=null;
	var wsrc=hostEvents.__blobText||"";var wself=this;var wa=null;var wtab=WORKER_TABLE;
	for(var wi=0;wi<wtab.length;wi++){var we=wtab[wi];if(wsrc.indexOf(we.m)>=0&&(!we.m2||wsrc.indexOf(we.m2)>=0)){wa=we;break}}
	rec("worker.source",[wire(wsrc.length)]);
	if(!wa){rec("worker.source_unrecognised",[wire(wsrc.length)]);hostEvents.__workerUnknown=(hostEvents.__workerUnknown||[]).concat([wsrc])}
	var wdeliver=function(){setTimeout(function(){rec("worker.message",[wire(wa.k)]);if(typeof wself.onmessage==="function")wself.onmessage({data:wa.v})},0)};
	if(wa&&wa.c)wdeliver();
	this.postMessage=function(m){rec("worker.postMessage",[wire(typeof m)]);if(wa&&!wa.c)wdeliver()};
	this.terminate=function(){rec("worker.terminate",[])};
	this.addEventListener=function(t){rec("worker.addEventListener",[wire(String(t))])};
	this.removeEventListener=function(t){rec("worker.removeEventListener",[wire(String(t))])}},writable:true,enumerable:false,configurable:true});
})();`)
	// One Animation table renders both hosts.
	return strings.NewReplacer(
		"ANIMATION_FIELDS", domRenderJS(liveAnimationFields(liveAnimationTiming{iterations: 1, easing: "linear", fill: "auto", direction: "normal"}), "animation"),
		// ips.js reads x-kpsdk-im out of its own script URL.
		"FP_SCRIPT_SRC", strconv.Quote(liveFPScriptSrc()),
		// The server sets KP_UIDz-ssn on the /fp page; an empty cookie leaves the
		// program with no session to continue.
		"FP_COOKIE", strconv.Quote(liveFPCookie()),
		"FP_PAGE_URL", strconv.Quote(liveFPPageURL()),
		// One Go table answers every captured worker source for both hosts, so
		// the rendered JS and the Go fixture cannot drift apart.
		"WORKER_TABLE", liveWorkerAnswerJS(),
		// The font presence table is measured once in Chrome and rendered from
		// the same Go map the Go fixture reads.
		"FONT_PRESENT", liveFontPresentJS(),
		"FONT_ERR_NAME", strconv.Quote(liveFontNetworkErrorName),
		"FONT_ERR_MSG", strconv.Quote(liveFontNetworkErrorMessage),
		// IdleDeadline, measured once in Chrome.
		"IDLE_DIDTIMEOUT", boolJS(liveIdleDeadlineDidTimeout),
		"IDLE_REMAINING", strconv.FormatFloat(liveIdleTimeRemainingMS, 'g', -1, 64),
		// The measured canvas pixels, rendered from the same Go table the Go
		// fixture reads, as latin1 strings so both hosts see identical bytes.
		"CANVAS_MEASURED", liveCanvasMeasuredJS(),
		// Element geometry, measured once in a real browser.
		"GEOMETRY_TABLE", liveGeometryTableJS(),
		"COMPUTED_TABLE", liveComputedStyleJS(),
		"SYSTEM_COLORS", liveSystemColorsJS(),
	).Replace(b.String())
}

// installBootstrapDOMFixture is the Go side of the same fixture.
func installBootstrapDOMFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), cleanWindow vm.LiveValue) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	boolean := func(b bool) vm.LiveValue { return vm.LivePrimitive(vm.Bool(b)) }
	undef := vm.LivePrimitive(vm.Undefined())
	null := vm.LivePrimitive(vm.Null())
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	fn := func(name string, length float64, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) (vm.LiveValue, error) {
		f, err := r.NativeFunction(name, length, false, body)
		return vm.LiveValue{Object: f}, err
	}
	// method defines an own data property holding a native function.
	method := func(o *vm.LiveOrdinaryObject, name string, length float64, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) error {
		f, err := fn(name, length, body)
		if err != nil {
			return err
		}
		return o.Set(str(name), f)
	}
	arg := func(a []vm.LiveValue, i int) vm.LiveValue {
		if i < len(a) {
			return a[i]
		}
		return undef
	}
	text := func(v vm.LiveValue) (string, error) { return r.Coercion.ToString(v) }
	// styleProto stands in for CSSStyleDeclaration.prototype: the live program
	// calls style.setProperty("all", "initial", "important") on a fresh span,
	// and with no such method the whole collector row became a TypeError
	// (chrome-cold-netlog row diff, 2026-10-25). Methods are non-enumerable so
	// Object.keys(style) stays Chrome's 741 names. A property name maps to the
	// camelCase own key; unknown names are ignored, as Chrome ignores them.
	styleProto, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	styleKey := func(name string) string {
		if strings.HasPrefix(name, "--") {
			return name
		}
		parts := strings.Split(strings.ToLower(name), "-")
		for i := 1; i < len(parts); i++ {
			if parts[i] != "" {
				parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
			}
		}
		return strings.Join(parts, "")
	}
	priorities := map[*vm.LiveOrdinaryObject]map[string]string{}
	styleThis := func(this vm.LiveValue) *vm.LiveOrdinaryObject {
		o, _ := this.Object.(*vm.LiveOrdinaryObject)
		return o
	}
	for _, m := range []struct {
		name   string
		length float64
		body   func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
	}{
		{"getPropertyValue", 1, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, err := text(arg(a, 0))
			if err != nil || styleThis(this) == nil {
				return str(""), err
			}
			v, err := styleThis(this).Get(str(styleKey(name)))
			if err != nil || v.Object != nil || v.Primitive.Kind != vm.KindString {
				return str(""), err
			}
			return v, nil
		}},
		{"getPropertyPriority", 1, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, err := text(arg(a, 0))
			if err != nil {
				return str(""), err
			}
			return str(priorities[styleThis(this)][styleKey(name)]), nil
		}},
		{"setProperty", 2, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			o := styleThis(this)
			name, err := text(arg(a, 0))
			if err != nil || o == nil {
				return undef, err
			}
			value, err := text(arg(a, 1))
			if err != nil {
				return undef, err
			}
			priority := ""
			if p := arg(a, 2); p.Object != nil || p.Primitive.Kind != vm.KindUndefined {
				if priority, err = text(p); err != nil {
					return undef, err
				}
			}
			record("style.setProperty", []vm.LiveValue{str(name), str(value), str(priority)})
			key := styleKey(name)
			if has, _ := o.Has(str(key)); !has && !strings.HasPrefix(name, "--") {
				return undef, nil
			}
			if priorities[o] == nil {
				priorities[o] = map[string]string{}
			}
			priorities[o][key] = priority
			return undef, o.Set(str(key), str(value))
		}},
		{"removeProperty", 1, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			o := styleThis(this)
			name, err := text(arg(a, 0))
			if err != nil || o == nil {
				return str(""), err
			}
			key := styleKey(name)
			old, err := o.Get(str(key))
			if err != nil || old.Object != nil || old.Primitive.Kind != vm.KindString {
				return str(""), err
			}
			delete(priorities[o], key)
			return old, o.Set(str(key), str(""))
		}},
	} {
		f, err := fn(m.name, m.length, m.body)
		if err != nil {
			return err
		}
		if _, err = styleProto.DefineOwnProperty(str(m.name), vm.LiveProperty{
			Value: f, Writable: true, Enumerable: false, Configurable: true}); err != nil {
			return err
		}
	}
	array := func(values []vm.LiveValue) (vm.LiveValue, error) {
		a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(values)))
		if err != nil {
			return vm.LiveValue{}, err
		}
		for i, v := range values {
			if err = a.Set(str(fmt.Sprint(i)), v); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: a}, nil
	}
	setAll := func(o *vm.LiveOrdinaryObject, pairs ...any) error {
		for i := 0; i+1 < len(pairs); i += 2 {
			key := pairs[i].(string)
			var value vm.LiveValue
			switch v := pairs[i+1].(type) {
			case string:
				value = str(v)
			case float64:
				value = num(v)
			case int:
				value = num(float64(v))
			case bool:
				value = boolean(v)
			case vm.LiveValue:
				value = v
			default:
				return fmt.Errorf("unsupported fixture property %s", key)
			}
			if err := o.Set(str(key), value); err != nil {
				return err
			}
		}
		return nil
	}

	// element builds the shared element shape.
	var element func(tag string) (*vm.LiveOrdinaryObject, error)
	// elementProto stands in for Element.prototype for members Chrome keeps
	// there, not on the instance. shadowRoot reads null (no open root) and is
	// not an own property: making it own flipped two own-property rows of the
	// decrypted body while fixing two null rows (§11.71).
	elementProto, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	// An accessor: the element's OPEN shadow root, else null (closed roots are
	// not exposed). Real body rows 84/346 read it right after
	// attachShadow({mode:"open"}); a constant null answered like no root.
	shadowRootGetter, err := fn("get shadowRoot", 0, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
		if root, ok := liveOpenShadowRoots[this.Object]; ok {
			return vm.LiveValue{Object: root}, nil
		}
		return null, nil
	})
	if err != nil {
		return err
	}
	if _, err = elementProto.DefineOwnProperty(str("shadowRoot"), vm.LiveProperty{
		Accessor: true, Getter: shadowRootGetter, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	// Element.prototype.checkVisibility: true for a rendered element (real
	// body row 425 reads document.body.checkVisibility()).
	checkVisibility, err := fn("checkVisibility", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return boolean(true), nil
	})
	if err != nil {
		return err
	}
	if _, err = elementProto.DefineOwnProperty(str("checkVisibility"), vm.LiveProperty{
		Value: checkVisibility, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	// detach removes child from its current parent's children list, as DOM
	// insertion and removal do. Without it removeChild/remove/re-append left
	// every node counted, so childElementCount only grew (real body row 292:
	// Chrome body 5, ours 9; §11.71).
	detach := func(child vm.LiveValue) error {
		if child.Object == nil {
			return nil
		}
		parent, err := child.Object.Get(str("parentNode"))
		if err != nil || parent.Object == nil {
			return err
		}
		kids, err := parent.Object.Get(str("children"))
		if err != nil || kids.Object == nil {
			return err
		}
		length, err := kids.Object.Get(str("length"))
		if err != nil {
			return err
		}
		kept := []vm.LiveValue{}
		for i := 0; i < int(length.Primitive.Num); i++ {
			v, err := kids.Object.Get(str(fmt.Sprint(i)))
			if err != nil {
				return err
			}
			if v.Object != child.Object {
				kept = append(kept, v)
			}
		}
		if len(kept) == int(length.Primitive.Num) {
			return nil
		}
		for i, v := range kept {
			if err = kids.Object.Set(str(fmt.Sprint(i)), v); err != nil {
				return err
			}
		}
		if err = kids.Object.Set(str("length"), num(float64(len(kept)))); err != nil {
			return err
		}
		if err = child.Object.Set(str("parentNode"), null); err != nil {
			return err
		}
		return child.Object.Set(str("parentElement"), null)
	}
	element = func(tag string) (*vm.LiveOrdinaryObject, error) {
		// Per-element class layer: Chrome's toString gives "[object HTMLDivElement]"
		// etc. (tag on the interface prototype; no-CDP oracle 2026-10-27).
		layer, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: elementProto}, r.Coercion)
		if err != nil {
			return nil, err
		}
		if _, err = layer.DefineOwnProperty(vm.LiveToStringTagKey(), vm.LiveProperty{Value: str(liveHTMLElementClass(tag)), Configurable: true}); err != nil {
			return nil, err
		}
		e, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: layer}, r.Coercion)
		if err != nil {
			return nil, err
		}
		liveDOMParents[e] = nil
		// baseURI is Node.baseURI, so EVERY node carries it and every node in
		// one document carries the SAME value — the document's base URL. The
		// fixture already sets it on `document`; elements were left without it,
		// and that is read from operands as the cause of a real failure:
		// `csc` runs `new URL(element.baseURI)`, which with an undefined base
		// threw "Failed to construct 'URL': Invalid URL", after which the catch
		// path read `.test` on undefined and threw again (remaining.md §7m).
		// Using the document's value here is not a guess for the same reason.
		if err = e.Set(str("baseURI"), str(liveFPPageURL())); err != nil {
			return nil, err
		}
		// attachShadow. In Chrome this is INHERITED from Element.prototype;
		// these fixture elements are plain objects with no Element in their
		// prototype chain, so it is installed as an own member here. That
		// difference is observable through getOwnPropertyNames, and is
		// recorded rather than hidden: the alternative is reparenting every
		// fixture element onto Element.prototype, which is a larger change.
		// MEASURED behaviour is in liveAttachShadowFunction.
		attachShadow, err := liveAttachShadowFunction(r, record)
		if err != nil {
			return nil, err
		}
		if _, err = e.DefineOwnProperty(str("attachShadow"), vm.LiveProperty{
			Value: attachShadow, Writable: true, Enumerable: false, Configurable: true}); err != nil {
			return nil, err
		}
		style, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: styleProto}, r.Coercion)
		if err != nil {
			return nil, err
		}
		// CSSStyleDeclaration own names, captured from Chrome and rendered into
		// the Node fixture from the same table. 737 names in Chrome's own order.
		style.Reserve(len(chromeStyleKeys))
		for _, key := range chromeStyleKeys {
			if err = style.Set(str(key), str("")); err != nil {
				return nil, err
			}
		}
		children, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		if err != nil {
			return nil, err
		}
		if err = setAll(e, "tagName", strings.ToUpper(tag), "nodeName", strings.ToUpper(tag), "style", vm.LiveValue{Object: style}, "children", vm.LiveValue{Object: children}, "childNodes", vm.LiveValue{Object: children}, "parentNode", null, "parentElement", null, "id", "", "className", ""); err != nil {
			return nil, err
		}
		// childElementCount follows children (rows 107/182/204/292/420 read it).
		countGetter, err := fn("get childElementCount", 0, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			target := vm.LiveValue{Object: e}
			if this.Object != nil {
				target = this
			}
			kids, err := target.Object.Get(str("children"))
			if err != nil || kids.Object == nil {
				return num(0), err
			}
			length, err := kids.Object.Get(str("length"))
			if err != nil {
				return num(0), err
			}
			return length, nil
		})
		if err != nil {
			return nil, err
		}
		if _, err = e.DefineOwnProperty(str("childElementCount"), vm.LiveProperty{Accessor: true, Getter: countGetter, Enumerable: true, Configurable: true}); err != nil {
			return nil, err
		}
		attributes := map[string]string{}
		if err = method(e, "setAttribute", 2, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			value, err := text(arg(a, 1))
			if err != nil {
				return vm.LiveValue{}, err
			}
			record(tag+".setAttribute", []vm.LiveValue{str(name), str(value)})
			attributes[strings.ToLower(name)] = value
			return undef, e.Set(str(name), str(value))
		}); err != nil {
			return nil, err
		}
		if err = method(e, "getAttribute", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			// Attributes, not properties: Chrome answers null for an attribute
			// never set, so getAttribute("style") on a fresh element is null,
			// not the CSSStyleDeclaration ("[object Object]") read before.
			// Reflected properties (id, class, src, …) count once non-empty.
			name = strings.ToLower(name)
			if v, ok := attributes[name]; ok {
				return str(v), nil
			}
			property := map[string]string{"class": "className"}[name]
			if property == "" {
				property = name
			}
			if _, reflected := map[string]bool{"id": true, "className": true, "src": true, "href": true, "type": true, "name": true}[property]; !reflected {
				return null, nil
			}
			got, err := e.Get(str(property))
			if err != nil || got.Object != nil || got.Primitive.Kind != vm.KindString || got.Primitive.Str == "" {
				return null, err
			}
			return got, nil
		}); err != nil {
			return nil, err
		}
		if err = method(e, "appendChild", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".appendChild", nil)
			child := arg(a, 0)
			if err := detach(child); err != nil {
				return vm.LiveValue{}, err
			}
			length, err := children.Get(str("length"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = children.Set(str(fmt.Sprint(int(length.Primitive.Num))), child); err != nil {
				return vm.LiveValue{}, err
			}
			if child.Object != nil {
				if _, node := liveDOMParents[child.Object]; node {
					liveDOMParents[child.Object] = e
				}
				if err = child.Object.Set(str("parentNode"), vm.LiveValue{Object: e}); err != nil {
					return vm.LiveValue{}, err
				}
				if err = child.Object.Set(str("parentElement"), vm.LiveValue{Object: e}); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return child, nil
		}); err != nil {
			return nil, err
		}
		if err = method(e, "removeChild", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".removeChild", nil)
			child := arg(a, 0)
			if err := detach(child); err != nil {
				return vm.LiveValue{}, err
			}
			if child.Object != nil {
				if _, node := liveDOMParents[child.Object]; node {
					liveDOMParents[child.Object] = nil
				}
				if err := child.Object.Set(str("parentNode"), null); err != nil {
					return vm.LiveValue{}, err
				}
				if err := child.Object.Set(str("parentElement"), null); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return child, nil
		}); err != nil {
			return nil, err
		}
		// The SDK's completion callback checks document.body.contains(iframe)
		// before teardown. A missing method rejected C after every collector
		// finished. DOM Standard: an inclusive descendant (including self) is
		// contained; null is not. https://dom.spec.whatwg.org/#dom-node-contains
		if err = method(e, "contains", 1, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".contains", nil)
			if _, node := liveDOMParents[this.Object]; !node {
				return vm.LiveValue{}, r.Coercion.TypeError("Illegal invocation")
			}
			other := arg(a, 0)
			if other.Object == nil && other.Symbol == nil && (other.Primitive.Kind == vm.KindNull || other.Primitive.Kind == vm.KindUndefined) {
				return vm.LivePrimitive(vm.Bool(false)), nil
			}
			if _, node := liveDOMParents[other.Object]; !node {
				return vm.LiveValue{}, fmt.Errorf("Node.contains argument conversion outside declared nodes is not implemented")
			}
			seen := map[vm.LiveObject]bool{}
			for current := other.Object; current != nil; current = liveDOMParents[current] {
				if current == this.Object {
					return vm.LivePrimitive(vm.Bool(true)), nil
				}
				if seen[current] {
					return vm.LiveValue{}, fmt.Errorf("declared DOM parent cycle")
				}
				seen[current] = true
			}
			return vm.LivePrimitive(vm.Bool(false)), nil
		}); err != nil {
			return nil, err
		}
		if err = method(e, "remove", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".remove", nil)
			return undef, detach(vm.LiveValue{Object: e})
		}); err != nil {
			return nil, err
		}
		// Web Animations. The /tl envelope's `an` field calls
		// createElement("div").animate({opacity…},{duration,iterations}); the
		// returned Animation carries the captured Chrome values.
		if err = method(e, "animate", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".animate", []vm.LiveValue{str(liveTypeOf(arg(a, 0))), str(liveTypeOf(arg(a, 1)))})
			return liveBuildAnimation(r, record, arg(a, 1))
		}); err != nil {
			return nil, err
		}
		if err = method(e, "getAnimations", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".getAnimations", nil)
			list, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: list}, nil
		}); err != nil {
			return nil, err
		}
		// clientWidth/clientHeight were ABSENT, so the program's character-width
		// probe read undefined 289 times and field `e` collected
		// "undefinedxundefined" for every entry. These accessors record what is
		// being measured, so the probe set can be replayed in a real browser.
		for _, n := range []string{"clientWidth", "clientHeight", "offsetWidth", "offsetHeight"} {
			name := n
			getter, err := r.NativeFunction("get "+name, 0, false,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					probe := liveGeometryProbe(e, tag, str)
					liveGeometryRecord(name, probe)
					if measured, ok := liveGeometryMeasured(name, probe); ok {
						return num(measured), nil
					}
					return undef, nil
				})
			if err != nil {
				return nil, err
			}
			if _, err = e.DefineOwnProperty(str(name), vm.LiveProperty{Accessor: true,
				Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		}
		if err = method(e, "getBoundingClientRect", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".getBoundingClientRect", nil)
			rect, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			// The border box, read from the SAME measured table the
			// offsetWidth accessor above reads. getBoundingClientRect reports
			// the border box, and offsetWidth/offsetHeight are that box rounded
			// to integers, so for an unrotated element they are the same two
			// numbers.
			//
			// This is measured, not guessed: every rect-shaped row in the
			// captured live plaintext is
			// <offsetWidth>x<offsetHeight>:<clientWidth>x<clientHeight> of a
			// probe already in liveGeometryTable. input|search {149,17,153,21}
			// is the captured 153x21:149x17; input|file {253,21,253,21} is
			// 253x21:253x21; input|time {100,20,104,24} is 104x24:100x20; and
			// color, checkbox and range match the same way.
			//
			// A probe with no measurement keeps a zero rect rather than an
			// invented one.
			probe := liveGeometryProbe(e, tag, str)
			var width, height float64
			if measured, ok := liveGeometryMeasured("offsetWidth", probe); ok {
				width = measured
			}
			if measured, ok := liveGeometryMeasured("offsetHeight", probe); ok {
				height = measured
			}
			// offsetWidth is the box ROUNDED; the rect is fractional where the
			// text is (submit/reset buttons), read from two decrypted real
			// bodies (rows 199/267 stable across sessions).
			if exact, ok := liveGeometryRectWidth[probe.id()]; ok {
				width = exact
			}
			if exact, ok := liveGeometryRectHeight[probe.id()]; ok {
				height = exact
			}
			return vm.LiveValue{Object: rect}, setAll(rect, "x", 0, "y", 0, "top", 0, "left", 0,
				"right", width, "bottom", height, "width", width, "height", height)
		}); err != nil {
			return nil, err
		}
		if err = method(e, "getClientRects", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record(tag+".getClientRects", nil)
			// ONE rect, not an empty list.
			//
			// An empty list is what a DISPLAY:NONE or detached element returns.
			// These elements are attached and rendered, and the envelope shows
			// the consequence of saying otherwise: field `i` carries
			// `eqk:"-1x-1:149x17"`, `ljg:"-1x-1:47x17"`,
			// `qdq:"-1x-1:253x21"` — the collector reads `rects[0]`, finds
			// nothing and writes a `-1x-1` sentinel for the first of each pair
			// (remaining.md §11.2).
			//
			// The captured live plaintext shows what belongs there: its
			// rect-shaped rows are `153x21:149x17`, `253x21:253x21`,
			// `129x16:129x16`, `104x24:100x20`, and our own `e` field already
			// reproduces the SECOND half of every pair exactly. So the first
			// half is the border-box rect and the second the content size —
			// equal for a div, four pixels larger for a form control.
			//
			// LIMITATION, stated rather than hidden: this returns the same rect
			// `getBoundingClientRect` returns, which is still all zeros, so the
			// sentinel becomes `0x0` rather than the real geometry. That is a
			// structural fix only; the WIDTHS AND HEIGHTS need a headed-Chrome
			// measurement of these elements, and the 13 captured pairs above are
			// the candidate table for when one exists. A zero rect is at least
			// what an unlaid-out attached element reports, where an empty list
			// claims the element is not rendered at all.
			rect, err := e.Get(str("getBoundingClientRect"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			callable, ok := rect.Object.(vm.LiveCallable)
			if !ok {
				return array(nil)
			}
			value, err := callable.Call(vm.LiveValue{Object: e}, nil)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return array([]vm.LiveValue{value})
		}); err != nil {
			return nil, err
		}
		for _, name := range []string{"addEventListener", "removeEventListener"} {
			listener := name
			if err = method(e, listener, 2, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				kind, err := text(arg(a, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				record(tag+"."+listener, []vm.LiveValue{str(kind)})
				return undef, nil
			}); err != nil {
				return nil, err
			}
		}
		return e, nil
	}

	context2d := func(canvas *vm.LiveOrdinaryObject) (vm.LiveValue, error) {
		c, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = setAll(c, "font", "10px sans-serif", "fillStyle", "#000", "strokeStyle", "#000", "textBaseline", "alphabetic", "globalCompositeOperation", "source-over", "canvas", vm.LiveValue{Object: canvas}); err != nil {
			return vm.LiveValue{}, err
		}
		for _, n := range []string{"beginPath", "moveTo", "lineTo", "stroke", "fill", "closePath", "save", "restore", "translate", "scale", "rotate", "transform", "setTransform", "quadraticCurveTo", "bezierCurveTo", "arc", "rect", "fillRect", "clearRect", "strokeRect", "fillText", "strokeText"} {
			name := n
			if err = method(c, name, 0, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				// The canvas fingerprint is the pixels this sequence renders, so
				// the ARGUMENTS matter: without them the sequence cannot be
				// replayed in a real browser to capture what it actually draws.
				liveCanvasRecord(name, a)
				record("ctx2d."+name, nil)
				return undef, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		// The drawing state is set by assignment (ctx.font = "..."), so these
		// are accessors rather than plain properties, or the sets are invisible
		// and the replay would draw with the wrong font and colours.
		for _, n := range []string{"font", "fillStyle", "strokeStyle", "textBaseline",
			"globalCompositeOperation", "lineWidth", "textAlign", "shadowBlur", "shadowColor",
			"globalAlpha", "lineJoin", "lineCap", "miterLimit", "filter", "direction"} {
			name := n
			current, _ := c.Get(str(name))
			held := current
			getter, err := r.NativeFunction("get "+name, 0, false,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return held, nil })
			if err != nil {
				return vm.LiveValue{}, err
			}
			setter, err := r.NativeFunction("set "+name, 1, false,
				func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
					held = arg(a, 0)
					liveCanvasRecord("set:"+name, a)
					return undef, nil
				})
			if err != nil {
				return vm.LiveValue{}, err
			}
			if _, err = c.DefineOwnProperty(str(name), vm.LiveProperty{Accessor: true,
				Getter: vm.LiveValue{Object: getter}, Setter: vm.LiveValue{Object: setter},
				Enumerable: true, Configurable: true}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = method(c, "measureText", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			s, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			fontValue, err := c.Get(str("font"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			font, err := text(fontValue)
			if err != nil {
				return vm.LiveValue{}, err
			}
			w := domFontWidth(s, font)
			record("ctx2d.measureText", []vm.LiveValue{str(s), str(font), num(w)})
			metrics, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: metrics}, setAll(metrics, "width", w, "actualBoundingBoxLeft", 0, "actualBoundingBoxRight", w, "fontBoundingBoxAscent", 8, "fontBoundingBoxDescent", 2)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(c, "getImageData", 4, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			dims := make([]float64, 4)
			for i := range dims {
				n, err := r.Coercion.ToNumber(arg(a, i))
				if err != nil {
					return vm.LiveValue{}, err
				}
				dims[i] = n
			}
			toInt := func(f float64) int {
				if f != f {
					return 0
				}
				return int(int32(int64(f)))
			}
			w, h := toInt(dims[2]), toInt(dims[3])
			if w < 0 {
				w = 0
			}
			if h < 0 {
				h = 0
			}
			n := w * h * 4
			liveCanvasRecord("getImageData", a[:4])
			record("ctx2d.getImageData", []vm.LiveValue{arg(a, 0), arg(a, 1), arg(a, 2), arg(a, 3), num(float64(n))})
			// Measured pixels when this read's size was captured from a real
			// browser; the declared ramp only as a visible fallback, which the
			// run reports so an unmeasured read cannot pass for a rendering.
			pixels, measured := liveCanvasPixels(w, h)
			puts := liveCanvasPuts[c]
			if !measured && len(puts) == 0 {
				pixels = make([]byte, n)
				for i := range pixels {
					pixels[i] = domImageByte(i)
				}
				liveCanvasUnmeasured = append(liveCanvasUnmeasured,
					fmt.Sprintf("%dx%d", w, h))
			} else if !measured {
				pixels = make([]byte, n)
			}
			// Pixels written by putImageData read back as written (after the
			// premultiplied round trip), over whatever else is there.
			sx, sy := toInt(dims[0]), toInt(dims[1])
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					if px, ok := puts[[2]int{sx + x, sy + y}]; ok {
						copy(pixels[(y*w+x)*4:], px[:])
					}
				}
			}
			// A browser's ImageData.data is a Uint8ClampedArray, never a
			// Uint8Array. This handed collectors the wrong brand until
			// Uint8ClampedArray existed in the realm (vm/liveuint8clamped.go).
			data, err := r.NewUint8ClampedArrayBytes(pixels)
			if err != nil {
				return vm.LiveValue{}, err
			}
			image, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: image}, setAll(image, "width", float64(w), "height", float64(h), "data", data)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(c, "putImageData", 3, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			w, h, data, err := liveImageDataParts(r, arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			dx, err := r.Coercion.ToNumber(arg(a, 1))
			if err != nil {
				return vm.LiveValue{}, err
			}
			dy, err := r.Coercion.ToNumber(arg(a, 2))
			if err != nil {
				return vm.LiveValue{}, err
			}
			record("ctx2d.putImageData", []vm.LiveValue{num(float64(w)), num(float64(h)), num(dx), num(dy)})
			if liveCanvasPuts[c] == nil {
				liveCanvasPuts[c] = map[[2]int][4]byte{}
			}
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					var px [4]byte
					copy(px[:], data[(y*w+x)*4:])
					liveCanvasPuts[c][[2]int{int(dx) + x, int(dy) + y}] = liveRoundTripPixel(px)
				}
			}
			return undef, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(c, "createLinearGradient", 4, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("ctx2d.createLinearGradient", nil)
			g, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: g}, method(g, "addColorStop", 2, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return undef, nil })
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(c, "isPointInPath", 2, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("ctx2d.isPointInPath", nil)
			return boolean(false), nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: c}, nil
	}

	contextGL := func(canvas *vm.LiveOrdinaryObject) (vm.LiveValue, error) {
		g, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		width, err := canvas.Get(str("width"))
		if err != nil {
			return vm.LiveValue{}, err
		}
		height, err := canvas.Get(str("height"))
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = setAll(g, "canvas", vm.LiveValue{Object: canvas}, "drawingBufferWidth", width, "drawingBufferHeight", height); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(g, "getParameter", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			n, err := r.Coercion.ToNumber(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			key := int(n)
			value := null
			// Answers come from the MEASURED table for this machine
			// (livegldata.go) before the older declared one. The measured set
			// covers 22 numeric parameters where the declared one had 10, and
			// it includes the three WebGL returns as typed ARRAYS —
			// MAX_VIEWPORT_DIMS, ALIASED_LINE_WIDTH_RANGE and
			// ALIASED_POINT_SIZE_RANGE. The old table answered
			// MAX_VIEWPORT_DIMS with a scalar, which is a type error and not
			// merely a wrong number.
			if float64(key) == n {
				if s, ok := liveGLRealStrings[key]; ok {
					value = str(s)
				} else if list, ok := liveGLRealArrays[key]; ok {
					values := make([]vm.LiveValue, 0, len(list))
					for _, f := range list {
						values = append(values, num(f))
					}
					built, err := array(values)
					if err != nil {
						return vm.LiveValue{}, err
					}
					value = built
				} else if f, ok := liveGLRealNumbers[key]; ok {
					value = num(f)
				} else if s, ok := domGLStrings[key]; ok {
					value = str(s)
				} else if f, ok := domGLNumbers[key]; ok {
					value = num(f)
				}
			}
			record("gl.getParameter", []vm.LiveValue{num(n), value})
			return value, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(g, "getExtension", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			record("gl.getExtension", []vm.LiveValue{str(name)})
			if name != "WEBGL_debug_renderer_info" {
				return null, nil
			}
			ext, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: ext}, setAll(ext, "UNMASKED_VENDOR_WEBGL", 37445, "UNMASKED_RENDERER_WEBGL", 37446)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(g, "getSupportedExtensions", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			// The MEASURED list for this machine: 36 extensions in Chrome's own
			// order. It used to return a single entry, which no WebGL2 context
			// reports and which the program can compare against its own
			// expectations.
			record("gl.getSupportedExtensions", []vm.LiveValue{num(float64(len(liveGLExtensions)))})
			values := make([]vm.LiveValue, 0, len(liveGLExtensions))
			for _, name := range liveGLExtensions {
				values = append(values, str(name))
			}
			return array(values)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(g, "getContextAttributes", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("gl.getContextAttributes", nil)
			attrs, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			// MEASURED: Chrome 155 reports ten attributes here, not four. The
			// missing six (desynchronized, failIfMajorPerformanceCaveat,
			// powerPreference, premultipliedAlpha, preserveDrawingBuffer,
			// xrCompatible) are readable and their absence is observable.
			for _, attribute := range liveGLContextAttributes {
				value := vm.LivePrimitive(vm.Bool(attribute.Bool))
				if attribute.Str != "" {
					value = str(attribute.Str)
				}
				if err = attrs.Set(str(attribute.Name), value); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: attrs}, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		for _, n := range []string{"createShader", "createProgram", "createBuffer", "bindBuffer", "bufferData", "shaderSource", "compileShader", "attachShader", "linkProgram", "useProgram", "viewport", "clear", "clearColor", "drawArrays", "enable", "disable", "getShaderPrecisionFormat"} {
			name := n
			if err = method(g, name, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("gl."+name, nil)
				return null, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		// Every constant the measured tables answer, not just five.
		//
		// The program reads a constant by NAME and feeds the number to
		// getParameter, so a name that does not exist becomes
		// getParameter(undefined) -> null, and `.join()` on null throws. That
		// left 24 measured parameters unreachable and produced four throws
		// per run at `c xmq getParameter ALIASED_LINE_WIDTH_RANGE join`.
		// liveGLConstantCoverage guarantees the name table covers every
		// measured key (livegldata_names.go).
		if err := liveGLConstantCoverage(); err != nil {
			return vm.LiveValue{}, err
		}
		for key, name := range liveGLConstantNames {
			if err := g.Set(str(name), num(float64(key))); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: g}, nil
	}

	// The live /fp page has TWO script elements, MEASURED in Chrome on the real
	// document: an INLINE one first (no src attribute, `src` property "", text
	// 356 characters) and then the ips.js one (src attribute, 419-character
	// absolute URL, text ""). The fixture carried only the second, so
	// document.getElementsByTagName("script") returned a one-element list where
	// a browser returns two, and any check that walks the list by index saw the
	// ips.js script at index 0 instead of the inline bootstrap.
	//
	// The inline script's text is the page's own KPSDK bootstrap, which
	// liveFPDocumentInnerHTML already reproduces from the measured structure
	// with placeholder tokens.
	fixtureInlineScript, err := element("script")
	if err != nil {
		return err
	}
	if err = fixtureInlineScript.Set(str("src"), str("")); err != nil {
		return err
	}
	// Content through `text` ONLY, which is what Chrome's own measurement used.
	//
	// This is an evidence-driven choice, not a guess. Adding the element with
	// `text` alone moved the `csc` check from "reading 'test'" to "reading
	// 'substr'" and grew the report by 2 bytes: it got further. Also setting
	// textContent, innerHTML and innerText — all of which a real script element
	// does expose — moved `csc` BACK to "reading 'test'" and the report back to
	// its previous size. So one of those three changes a branch for the worse,
	// and until it is known which and why, the fixture carries only the
	// property that measurably helped. The three missing content accessors are
	// a recorded gap.
	if err = fixtureInlineScript.Set(str("text"), str(liveFPInlineScriptText())); err != nil {
		return err
	}
	// innerHTML is DELIBERATELY NOT set here, and this is now measured twice.
	// The `csc` throw path ends `... value src      innerHTML substr`, so the
	// check does read `.innerHTML` and gets undefined — which looks like a gap.
	// But setting it to liveFPInlineScriptText() moved `csc` BACKWARDS, from
	// `reading 'substr'` to `reading 'test'`, and added a new
	// `TypeError: Failed to construct 'URL': Invalid URL`. The reason is that
	// liveFPInlineScriptText() is the measured STRUCTURE with placeholder
	// tokens, not the page's real bootstrap text: once the content is readable
	// the check parses it and builds a URL out of it, and a placeholder is not
	// a URL. So exposing innerHTML is only correct once the REAL inline script
	// text is captured from the live /fp document. Until then the undefined
	// read is the lesser wrong, and the real text is the recorded gap.
	// crossOrigin is null in Chrome, which this helper cannot express, so it is
	// left absent rather than set to a wrong value; no decoded check has been
	// observed reading it.
	// innerHTML is exposed ONLY when a real capture was supplied, which is what
	// the measurement above demands. With the placeholder text, exposing it
	// moved `csc` backwards (from `reading 'substr'` to `reading 'test'`) and
	// added a `Failed to construct 'URL': Invalid URL`, because the check
	// parses the content and a placeholder MC token is not parseable. With the
	// real text from a live /fp document (LIVE_FP_INLINE_TEXT, see
	// liveurlfixture.go) that objection does not apply, and the `csc` throw is
	// precisely a read of this property: operands at the throw site are
	//     element["src"] -> ""   ,  element["innerHTML"] -> undefined  , "substr"
	// so an inline script (empty src) is having its content inspected.
	if text, ok := liveFPInlineScriptCaptured(); ok {
		if err = fixtureInlineScript.Set(str("innerHTML"), str(text)); err != nil {
			return err
		}
	}
	if err = setAll(fixtureInlineScript, "type", "", "async", false, "defer", false,
		"nonce", "", "integrity", ""); err != nil {
		return err
	}
	fixtureScript, err := element("script")
	if err != nil {
		return err
	}
	if err = fixtureScript.Set(str("src"), str(liveFPScriptSrc())); err != nil {
		return err
	}
	// The external ips.js script element: MEASURED text "" in Chrome, and
	// innerHTML "" for the same reason as above — the `csc` walk reads both
	// elements, so the second one needs them too or the same undefined read
	// happens one index later.
	if err = fixtureScript.Set(str("text"), str("")); err != nil {
		return err
	}
	if err = fixtureScript.Set(str("innerHTML"), str("")); err != nil {
		return err
	}
	scriptElements := []vm.LiveValue{{Object: fixtureInlineScript}, {Object: fixtureScript}}
	if liveFPSession != nil && len(liveFPSession.Scripts) > 0 {
		scriptElements = nil
		for _, input := range liveFPSession.Scripts {
			node, nodeErr := element("script")
			if nodeErr != nil {
				return nodeErr
			}
			src := input.Src
			if src != "" {
				fields, ok := liveURLFields(src, liveFPSession.PageURL)
				if !ok {
					return fmt.Errorf("unsupported acquired script URL")
				}
				src = fields["href"]
			}
			if err = setAll(node, "src", src, "text", input.Text, "innerHTML", input.Text,
				"textContent", input.Text, "type", "", "async", false, "defer", false); err != nil {
				return err
			}
			scriptElements = append(scriptElements, vm.LiveValue{Object: node})
		}
	}

	var createElement func(tag string) (*vm.LiveOrdinaryObject, error)
	createElement = func(tag string) (*vm.LiveOrdinaryObject, error) {
		record("document.createElement", []vm.LiveValue{str(tag)})
		e, err := element(tag)
		if err != nil {
			return nil, err
		}
		switch tag {
		case "div":
			getter, err := fn("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return str(""), nil })
			if err != nil {
				return nil, err
			}
			setter, err := fn("set", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				markup, err := text(arg(a, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				record("div.innerHTML", []vm.LiveValue{str(markup)})
				frame, err := createElement("iframe")
				if err != nil {
					return vm.LiveValue{}, err
				}
				if err = frame.Set(str("parentNode"), vm.LiveValue{Object: e}); err != nil {
					return vm.LiveValue{}, err
				}
				next, err := array([]vm.LiveValue{{Object: frame}})
				if err != nil {
					return vm.LiveValue{}, err
				}
				return undef, e.Set(str("children"), next)
			})
			if err != nil {
				return nil, err
			}
			if _, err = e.DefineOwnProperty(str("innerHTML"), vm.LiveProperty{Accessor: true, Getter: getter, Setter: setter, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		case "iframe":
			if err = e.Set(str("src"), str("")); err != nil {
				return nil, err
			}
			windowGetter, err := fn("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("iframe.contentWindow", nil)
				parent, err := e.Get(str("parentNode"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				if parent.Object == nil {
					return null, nil
				}
				return cleanWindow, nil
			})
			if err != nil {
				return nil, err
			}
			if _, err = e.DefineOwnProperty(str("contentWindow"), vm.LiveProperty{Accessor: true, Getter: windowGetter, Setter: undef, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
			documentGetter, err := fn("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("iframe.contentDocument", nil)
				return null, nil
			})
			if err != nil {
				return nil, err
			}
			if _, err = e.DefineOwnProperty(str("contentDocument"), vm.LiveProperty{Accessor: true, Getter: documentGetter, Setter: undef, Enumerable: true, Configurable: true}); err != nil {
				return nil, err
			}
		case "canvas":
			if err = setAll(e, "width", 300, "height", 150); err != nil {
				return nil, err
			}
			if err = method(e, "getContext", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				kind, err := text(arg(a, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				width, err := e.Get(str("width"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				height, err := e.Get(str("height"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				record("canvas.getContext", []vm.LiveValue{str(kind), width, height})
				switch kind {
				case "2d":
					return context2d(e)
				case "webgl", "webgl2", "experimental-webgl":
					return contextGL(e)
				}
				return null, nil
			}); err != nil {
				return nil, err
			}
			if err = method(e, "toDataURL", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("canvas.toDataURL", nil)
				return str("data:image/png;base64," + strings.Repeat("A", 32)), nil
			}); err != nil {
				return nil, err
			}
		case "input":
			if err = setAll(e, "type", "text", "value", "", "checked", false, "placeholder", "", "disabled", false, "readOnly", false, "maxLength", 524288, "size", 20, "selectionStart", 0, "selectionEnd", 0); err != nil {
				return nil, err
			}
			// input.webkitEntries is an EMPTY array until files are dropped
			// on the element. The program's file-path sweep reads it after
			// assigning input.files (operands: items, add, files,
			// webkitEntries) and reports -4 when it is missing, -2 when it is
			// empty. Three real Chromiums report -2 for all 27 paths (phone
			// row 35, Edge row 440, Mac Chrome 157 on sso row 7).
			if liveInputWebkitEntries {
				empty, err := array(nil)
				if err != nil {
					return nil, err
				}
				if err = e.Set(str("webkitEntries"), empty); err != nil {
					return nil, err
				}
			}
		case "video", "audio":
			// These INHERIT canPlayType from HTMLMediaElement.prototype. They
			// used to get an OWN canPlayType with a hardcoded switch here, and
			// that was wrong three ways at once, each of which a media check
			// can see directly:
			//
			//  1. The answers disagreed with the generated real-Chrome table in
			//     livechromedata.go. The switch returned **"probably"** for
			//     `video/mp4`; real Chrome 155 returns **"maybe"**. Two
			//     contradictory answers lived in this one codebase and the
			//     element used the wrong one.
			//  2. `video.canPlayType !== audio.canPlayType`. MEASURED in real
			//     Chrome, they are the SAME function object, because it is one
			//     member of HTMLMediaElement.prototype.
			//  3. It was an OWN property of the element. In Chrome
			//     `canPlayType` is an own member of HTMLMediaElement.prototype
			//     and of nothing else, so
			//     `hasOwnProperty("canPlayType")` on the element is false.
			//
			// This matters concretely: the program's media check (`smc`) is one
			// of only TWO checks that write `verdict = true` in our run
			// (remaining.md §2.23a), and it walks exactly `video/mp4`,
			// `audio/x-m4a` and `audio/acc`.
			//
			// liveMediaPrototype is read lazily because the media fixture is
			// installed after this one. If it is absent the element is left
			// without canPlayType rather than given a wrong answer, so the gap
			// shows up as a visible failure.
			if liveMediaPrototype != nil {
				if _, err = e.SetPrototypeOf(vm.LiveValue{Object: liveMediaPrototype}); err != nil {
					return nil, err
				}
			}
		}
		return e, nil
	}

	documentFixture, err := object()
	if err != nil {
		return err
	}
	html, err := element("html")
	if err != nil {
		return err
	}
	// documentElement.innerHTML: the SDK's `loc` check reads a prefix of it,
	// and only `div` carried an innerHTML accessor, so this read was undefined
	// and the check threw. See liveFPDocumentInnerHTML for what it returns and
	// for the live-serialization limitation.
	if innerHTML, e := fn("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("documentElement.innerHTML", nil)
		return str(liveFPDocumentInnerHTML()), nil
	}); e != nil {
		return e
	} else if _, e = html.DefineOwnProperty(str("innerHTML"),
		vm.LiveProperty{Accessor: true, Getter: innerHTML, Enumerable: true, Configurable: true}); e != nil {
		return e
	}
	head, err := element("head")
	if err != nil {
		return err
	}
	body, err := element("body")
	if err != nil {
		return err
	}
	// Through html.appendChild, so <html>'s children stay the one live list
	// its appendChild/removeChild maintain: replacing it with a separate
	// [head, body] array hid every node the program appended to <html> (real
	// Chrome lists the SDK's IFRAME there: "HEAD,BODY,IFRAME").
	if htmlAppend, e := html.Get(str("appendChild")); e != nil || htmlAppend.Object == nil {
		return fmt.Errorf("html.appendChild missing: %v", e)
	} else {
		caller, ok := htmlAppend.Object.(interface {
			Call(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
		})
		if !ok {
			return fmt.Errorf("html.appendChild not callable")
		}
		for _, child := range []*vm.LiveOrdinaryObject{head, body} {
			if _, e = caller.Call(vm.LiveValue{Object: html}, []vm.LiveValue{{Object: child}}); e != nil {
				return e
			}
		}
	}
	// The document's own top-level elements, as Chrome's parser creates them
	// (real body row 204: head.childElementCount 2). Script text is skipped,
	// not executed.
	// Page realm only: the program's own iframe is about:blank (html, head,
	// body), which is what row 202 counts there.
	if liveFPSession != nil && cleanWindow.Object != vm.LiveObject(r.Global) {
		headTags, bodyTags := liveFPTopLevelTags(liveFPSession.InnerHTML)
		for _, pair := range []struct {
			parent *vm.LiveOrdinaryObject
			tags   []liveFPTag
		}{{head, headTags}, {body, bodyTags}} {
			appendFn, err := pair.parent.Get(str("appendChild"))
			if err != nil || appendFn.Object == nil {
				return err
			}
			for _, t := range pair.tags {
				child, err := element(t.name)
				if err != nil {
					return err
				}
				for k, v := range t.attrs {
					if err = child.Set(str(k), str(v)); err != nil {
						return err
					}
				}
				if _, err = appendFn.Object.(vm.LiveCallable).Call(vm.LiveValue{Object: pair.parent}, []vm.LiveValue{{Object: child}}); err != nil {
					return err
				}
			}
		}
	}
	for _, child := range []*vm.LiveOrdinaryObject{head, body} {
		liveDOMParents[child] = html
		if err = child.Set(str("parentNode"), vm.LiveValue{Object: html}); err != nil {
			return err
		}
		if err = child.Set(str("parentElement"), vm.LiveValue{Object: html}); err != nil {
			return err
		}
	}
	if err = setAll(documentFixture, "documentElement", vm.LiveValue{Object: html}, "head", vm.LiveValue{Object: head}, "body", vm.LiveValue{Object: body},
		"readyState", "complete", "hidden", false, "visibilityState", "visible",
		"referrer", "", "cookie", liveFPCookie(), "title", "", "characterSet", "UTF-8",
		"compatMode", "CSS1Compat", "contentType", "text/html",
		// new URL(scriptSrc, document.baseURI) needs a base.
		"baseURI", liveFPPageURL(), "URL", liveFPPageURL(), "documentURI", liveFPPageURL()); err != nil {
		return err
	}
	if err = method(documentFixture, "createElement", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		tag, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		e, err := createElement(strings.ToLower(tag))
		if err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: e}, nil
	}); err != nil {
		return err
	}
	// Re-measured in REAL Chrome 155 (it previously said "Chrome 152", the
	// headless build of §2.7): document.hasStorageAccess() resolves true and
	// document.requestStorageAccess() resolves undefined, with
	// requestStorageAccess an own member of Document.prototype, length 0.
	//
	// CONTEXT CAVEAT, and it is a real one. Both were measured on a TOP-LEVEL
	// /fp document, and in production /fp is a THIRD-PARTY iframe inside
	// twitch.tv. Storage access is exactly the API family whose answers depend
	// on that: in a third-party frame `hasStorageAccess()` is normally false
	// and `requestStorageAccess()` rejects without a user gesture, where
	// top-level gives true and resolves. So these two values, and the
	// `storage-access` / `top-level-storage-access` permission states in
	// livepermissions.go, are measured in the WRONG CONTEXT and are recorded
	// as such rather than trusted. Measuring them properly needs evaluation
	// INSIDE a cross-origin iframe, which the parent cannot reach.
	// document.styleSheets was ABSENT, on both realms.
	//
	// Traced from the `Symbol(Symbol.iterator)` throws (8 per run) through the
	// throws report's own path: `qek nmq document styleSheets push bind`. The
	// program reads `document.styleSheets` on the second realm and spreads or
	// iterates it, so an undefined value threw on its iterator lookup.
	//
	// The value is DEFINITIONAL rather than measured, which is why it can be
	// supplied here. `document.styleSheets` is a StyleSheetList, and both
	// documents in play have no stylesheet at all: the /fp document's own
	// markup is script-only (no <style>, no <link rel=stylesheet>), and the
	// executor's iframe is never given a src, so its document is about:blank.
	// An empty list is what Chrome reports for both.
	//
	// Shaped as a real StyleSheetList: `length`, `item`, and Symbol.iterator
	// delegating to an array's own values iterator so `Array.from` and spread
	// both work through the realm's own iteration protocol rather than a
	// second implementation.
	styleSheets, err := object()
	if err != nil {
		return err
	}
	if err = styleSheets.Set(str("length"), num(0)); err != nil {
		return err
	}
	if err = method(styleSheets, "item", 1, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("document.styleSheets.item", nil)
		return null, nil
	}); err != nil {
		return err
	}
	emptySheets, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return err
	}
	sheetIterator, err := emptySheets.Get(vm.LiveIteratorKey())
	if err != nil {
		return err
	}
	if callable, ok := sheetIterator.Object.(vm.LiveCallable); ok {
		iterate, err := r.NativeFunction("[Symbol.iterator]", 0, false,
			func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return callable.Call(vm.LiveValue{Object: emptySheets}, nil)
			})
		if err != nil {
			return err
		}
		if _, err = styleSheets.DefineOwnProperty(vm.LiveIteratorKey(),
			vm.LiveProperty{Value: vm.LiveValue{Object: iterate}, Writable: true, Configurable: true}); err != nil {
			return err
		}
	}
	if err = documentFixture.Set(str("styleSheets"), vm.LiveValue{Object: styleSheets}); err != nil {
		return err
	}
	if err = method(documentFixture, "hasStorageAccess", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("document.hasStorageAccess", nil)
		return r.FulfilledPromise(vm.LivePrimitive(vm.Bool(true)))
	}); err != nil {
		return err
	}
	// requestStorageAccess was ABSENT. The program's storage-access path is
	// where three of the five never-settling promises sit (§2.26), so a
	// missing member there is worth having even though its value is
	// context-suspect.
	if err = method(documentFixture, "requestStorageAccess", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("document.requestStorageAccess", nil)
		return r.FulfilledPromise(vm.LivePrimitive(vm.Undefined()))
	}); err != nil {
		return err
	}
	if err = method(documentFixture, "getElementsByTagName", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		tag, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		tag = strings.ToLower(tag)
		record("document.getElementsByTagName", []vm.LiveValue{str(tag)})
		if tag == "script" {
			// Both, in document order: inline first, then ips.js.
			return array(scriptElements)
		}
		return array(nil)
	}); err != nil {
		return err
	}
	for _, n := range []string{"querySelector", "getElementById"} {
		name := n
		if err = method(documentFixture, name, 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			s, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			record("document."+name, []vm.LiveValue{str(s)})
			return null, nil
		}); err != nil {
			return err
		}
	}
	if err = method(documentFixture, "querySelectorAll", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		s, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("document.querySelectorAll", []vm.LiveValue{str(s)})
		// "*" and bare tag names, in tree order from documentElement (real
		// body rows 202/434 count querySelectorAll("*") in both realms).
		selector := strings.ToLower(strings.TrimSpace(s))
		if selector != "*" && !liveSimpleTagSelector.MatchString(selector) {
			return array(nil)
		}
		found := []vm.LiveValue{}
		var walk func(node vm.LiveValue) error
		walk = func(node vm.LiveValue) error {
			if node.Object == nil {
				return nil
			}
			tagValue, err := node.Object.Get(str("tagName"))
			if err != nil {
				return err
			}
			if selector == "*" || (tagValue.Object == nil && strings.ToLower(tagValue.Primitive.Str) == selector) {
				found = append(found, node)
			}
			kids, err := node.Object.Get(str("children"))
			if err != nil || kids.Object == nil {
				return err
			}
			length, err := kids.Object.Get(str("length"))
			if err != nil {
				return err
			}
			for i := 0; i < int(length.Primitive.Num); i++ {
				child, err := kids.Object.Get(str(fmt.Sprint(i)))
				if err != nil {
					return err
				}
				if err = walk(child); err != nil {
					return err
				}
			}
			return nil
		}
		if err = walk(vm.LiveValue{Object: html}); err != nil {
			return vm.LiveValue{}, err
		}
		return array(found)
	}); err != nil {
		return err
	}
	if err = method(documentFixture, "createEvent", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		kind, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("document.createEvent", []vm.LiveValue{str(kind)})
		// Desktop Chrome (no touch) has no TouchEvent interface for
		// createEvent: NotSupportedError (decrypted real body row 428).
		// A touch device has it (phone row 49: true).
		if liveCurrentSession.device().Mobile == nil && (strings.EqualFold(kind, "TouchEvent") || strings.EqualFold(kind, "TouchEvents")) {
			return vm.LiveValue{}, r.Coercion.TypeError("Failed to execute 'createEvent' on 'Document': The provided event type ('" + kind + "') is invalid.")
		}
		event, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(event, "initEvent", 3, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return undef, nil }); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: event}, event.Set(str("type"), str(kind))
	}); err != nil {
		return err
	}
	if err = method(documentFixture, "createTextNode", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		value, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("document.createTextNode", nil)
		node, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: node}, node.Set(str("nodeValue"), str(value))
	}); err != nil {
		return err
	}
	for _, n := range []string{"addEventListener", "removeEventListener"} {
		name := n
		if err = method(documentFixture, name, 2, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			kind, err := text(arg(a, 0))
			if err != nil {
				return vm.LiveValue{}, err
			}
			record("document."+name, []vm.LiveValue{str(kind)})
			return undef, nil
		}); err != nil {
			return err
		}
	}
	if _, err = r.Global.DefineOwnProperty(str("document"), vm.LiveProperty{Value: vm.LiveValue{Object: documentFixture}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	computed, err := fn("getComputedStyle", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		record("getComputedStyle", nil)
		s, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		// The probe key of the element this call was made on, so
		// getPropertyValue can answer from the measurement for that element
		// rather than returning "" and turning parseFloat into NaN.
		var probe liveGeometryProbeKey
		if len(args) > 0 && args[0].Object != nil {
			tagValue, _ := args[0].Object.Get(str("tagName"))
			tag := ""
			if tagValue.Object == nil && tagValue.Primitive.Kind == vm.KindString {
				tag = strings.ToLower(tagValue.Primitive.Str)
			}
			probe = liveGeometryProbe(args[0].Object, tag, str)
			// Recorded here as well: a probe read only through
			// getComputedStyle never touches the geometry accessors, so it
			// would otherwise be missing from the replay set entirely — which
			// is exactly why field `fs`'s second sub-probe stayed NaN.
			liveGeometryRecord("getComputedStyle", probe)
		}
		// The CSS system-color census sets el.style.color to a system-color
		// keyword and reads the computed colour back. Resolve it from the
		// measured table (livesystemcolors.go) so the single largest /tl row
		// is populated instead of 72 empty strings.
		resolvedColor := ""
		if len(args) > 0 && args[0].Object != nil {
			if styleValue, e := args[0].Object.Get(str("style")); e == nil && styleValue.Object != nil {
				if colorValue, e := styleValue.Object.Get(str("color")); e == nil &&
					colorValue.Object == nil && colorValue.Primitive.Kind == vm.KindString {
					if rgb, ok := liveSystemColors[colorValue.Primitive.Str]; ok {
						resolvedColor = rgb
					}
				}
			}
		}
		if err = method(s, "getPropertyValue", 1, func(_ vm.LiveValue, inner []vm.LiveValue) (vm.LiveValue, error) {
			name := ""
			if len(inner) > 0 && inner[0].Object == nil && inner[0].Primitive.Kind == vm.KindString {
				name = inner[0].Primitive.Str
			}
			if name == "color" && resolvedColor != "" {
				return str(resolvedColor), nil
			}
			if value, ok := liveComputedStyleFor(probe, name); ok {
				return str(value), nil
			}
			record("getComputedStyle.unmeasured", []vm.LiveValue{str(name)})
			return str(""), nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		colorProp := resolvedColor
		if colorProp == "" {
			colorProp = "rgb(0, 0, 0)"
		}
		// Chrome's UA stylesheet: metadata elements compute display:none,
		// everything here is otherwise block. z-index of a non-positioned box
		// computes to "auto" (the element-describer collector reads zIndex).
		display := "block"
		// One line of text at the default 16px font computes to 18px high in
		// Chrome on this Mac (decrypted real bodies row 383: a div holding "a");
		// an empty block is 0px.
		height := "0px"
		if len(args) > 0 && args[0].Object != nil {
			for _, key := range []string{"innerText", "textContent"} {
				if v, e := args[0].Object.Get(str(key)); e == nil && v.Object == nil && v.Primitive.Kind == vm.KindString && v.Primitive.Str != "" {
					height = liveLineHeight
				}
			}
		}
		if len(args) > 0 && args[0].Object != nil {
			if tagValue, e := args[0].Object.Get(str("tagName")); e == nil && tagValue.Object == nil {
				switch strings.ToLower(tagValue.Primitive.Str) {
				case "head", "script", "style", "meta", "title", "link", "noscript", "template":
					display = "none"
				}
			}
		}
		return vm.LiveValue{Object: s}, setAll(s, "length", 0, "zIndex", "auto", "opacity", "1", "display", display, "visibility", "visible", "position", "static", "fontFamily", liveComputedFontFamily(args, str), "fontSize", "16px", "width", "0px", "height", height, "color", colorProp)
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("getComputedStyle"), vm.LiveProperty{Value: computed, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	consoleFixture, err := object()
	if err != nil {
		return err
	}
	for _, n := range domConsoleMethods {
		name := n
		if err = method(consoleFixture, name, 0, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			record("console."+name, []vm.LiveValue{num(float64(len(a)))})
			// Real Chrome 155, DevTools closed (no-CDP oracle,
			// evidence/2026-10-26/oracle/consolelog): console.log(err) reads
			// err.name then err.message once each, synchronously, never
			// stack. Kasada counts these getters (DevTools detector).
			if name == "log" || name == "info" || name == "warn" || name == "error" || name == "debug" {
				for _, arg := range a {
					if _, isError := arg.Object.(*vm.LiveErrorObject); isError {
						if _, err := arg.Object.Get(str("name")); err != nil {
							return undef, err
						}
						if _, err := arg.Object.Get(str("message")); err != nil {
							return undef, err
						}
					}
				}
			}
			return undef, nil
		}); err != nil {
			return err
		}
	}
	if _, err = r.Global.DefineOwnProperty(str("console"), vm.LiveProperty{Value: vm.LiveValue{Object: consoleFixture}, Writable: true, Enumerable: false, Configurable: true}); err != nil {
		return err
	}
	// requestIdleCallback / cancelIdleCallback, measured in Chrome 152 (see the
	// JS twin above). Fired through the realm's own setTimeout so the callback
	// takes the same queue turn on both hosts.
	nextIdleHandle := liveIdleHandleSource()
	cancelledIdle := map[float64]bool{}
	if err = method(r.Global, "requestIdleCallback", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		handle := nextIdleHandle()
		timeout := null
		if opts := arg(a, 1); opts.Object != nil {
			if t, getErr := opts.Object.Get(str("timeout")); getErr == nil && t.Object == nil &&
				t.Primitive.Kind == vm.KindNumber {
				timeout = num(t.Primitive.Num)
			}
		}
		record("window.requestIdleCallback", []vm.LiveValue{str(liveTypeOf(arg(a, 0))), timeout})
		callback := arg(a, 0)
		fire, err := r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			if cancelledIdle[handle] {
				return undef, nil
			}
			record("idle.deadline", []vm.LiveValue{num(liveIdleTimeRemainingMS)})
			callable, ok := callback.Object.(vm.LiveCallable)
			if !ok {
				return undef, nil
			}
			deadline, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = setAll(deadline, "didTimeout",
				vm.LivePrimitive(vm.Bool(liveIdleDeadlineDidTimeout))); err != nil {
				return vm.LiveValue{}, err
			}
			if err = method(deadline, "timeRemaining", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return num(liveIdleTimeRemainingMS), nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
			return callable.Call(undef, []vm.LiveValue{{Object: deadline}})
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		timer, err := liveHostSetTimeout(r)
		if err != nil {
			return vm.LiveValue{}, err
		}
		schedule, ok := timer.Object.(vm.LiveCallable)
		if !ok {
			return vm.LiveValue{}, fmt.Errorf("requestIdleCallback needs a callable setTimeout")
		}
		if _, err = schedule.Call(undef, []vm.LiveValue{{Object: fire}, num(0)}); err != nil {
			return vm.LiveValue{}, err
		}
		return num(handle), nil
	}); err != nil {
		return err
	}
	if err = method(r.Global, "cancelIdleCallback", 1, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		handle := arg(a, 0).Primitive.Num
		record("window.cancelIdleCallback", []vm.LiveValue{num(handle)})
		cancelledIdle[handle] = true
		return undef, nil
	}); err != nil {
		return err
	}
	// FontFace, measured in Chrome 152 on macOS (see the JS twin above). The
	// program probes 20 local families and reads resolve/reject as presence.
	fontFace, err := r.NativeFunction("FontFace", 2, true, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		family, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("window.FontFace", []vm.LiveValue{str(family)})
		face, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		status := "unloaded"
		if err = setAll(face, "family", str(liveFontFamily(family))); err != nil {
			return vm.LiveValue{}, err
		}
		statusGetter, err := r.NativeFunction("status", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return str(status), nil
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if _, err = face.DefineOwnProperty(str("status"), vm.LiveProperty{
			Getter: vm.LiveValue{Object: statusGetter}, Configurable: true, Accessor: true}); err != nil {
			return vm.LiveValue{}, err
		}
		load := func() (vm.LiveValue, error) {
			record("fontFace.load", []vm.LiveValue{str(family)})
			if liveFontPresent(family) {
				status = "loaded"
				return r.FulfilledPromise(vm.LiveValue{Object: face})
			}
			status = "error"
			// Declared stand-in for a DOMException: the realm has none, and the
			// program only reads name/message off the rejection.
			reason, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = setAll(reason, "name", str(liveFontNetworkErrorName),
				"message", str(liveFontNetworkErrorMessage)); err != nil {
				return vm.LiveValue{}, err
			}
			return r.RejectedPromise(vm.LiveValue{Object: reason})
		}
		if err = method(face, "load", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return load()
		}); err != nil {
			return vm.LiveValue{}, err
		}
		loadedGetter, err := r.NativeFunction("loaded", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return load()
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if _, err = face.DefineOwnProperty(str("loaded"), vm.LiveProperty{
			Getter: vm.LiveValue{Object: loadedGetter}, Configurable: true, Accessor: true}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: face}, nil
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("FontFace"), vm.LiveProperty{
		Value: vm.LiveValue{Object: fontFace}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	// DataTransfer, measured in Chrome 152 (see the JS twin above). The program
	// adds a File to dt.items and reads dt.files[0].name back as a sandbox
	// probe; the window-surface stub returned undefined, so every such read
	// threw and the field never filled.
	dataTransfer, err := r.NativeFunction("DataTransfer", 0, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("window.DataTransfer", nil)
		dt, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		held := []vm.LiveValue{}
		items, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		syncLength := func(o vm.LiveObject) error {
			return o.Set(str("length"), num(float64(len(held))))
		}
		if err = syncLength(items); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(items, "add", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			entry := arg(args, 0)
			record("dataTransfer.items.add", []vm.LiveValue{str(liveTypeOf(entry))})
			if entry.Object == nil {
				return null, nil
			}
			held = append(held, entry)
			kind := ""
			if t, err := entry.Object.Get(str("type")); err == nil && t.Object == nil {
				kind = t.Primitive.Str
			}
			item, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = setAll(item, "kind", str("file"), "type", str(kind)); err != nil {
				return vm.LiveValue{}, err
			}
			if err = items.Set(str(strconv.Itoa(len(held)-1)), vm.LiveValue{Object: item}); err != nil {
				return vm.LiveValue{}, err
			}
			if err = syncLength(items); err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: item}, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(items, "clear", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("dataTransfer.items.clear", nil)
			held = held[:0]
			return undef, syncLength(items)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(items, "remove", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			record("dataTransfer.items.remove", []vm.LiveValue{str(liveTypeOf(arg(args, 0)))})
			if index := int(arg(args, 0).Primitive.Num); index >= 0 && index < len(held) {
				held = append(held[:index], held[index+1:]...)
			}
			return undef, syncLength(items)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = dt.Set(str("items"), vm.LiveValue{Object: items}); err != nil {
			return vm.LiveValue{}, err
		}
		// files is rebuilt per read, as a live FileList is.
		files, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		refreshFiles := func() error {
			for i, held := range held {
				if err := files.Set(str(strconv.Itoa(i)), held); err != nil {
					return err
				}
			}
			return files.Set(str("length"), num(float64(len(held))))
		}
		if err = method(files, "item", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			if index := int(arg(args, 0).Primitive.Num); index >= 0 && index < len(held) {
				return held[index], nil
			}
			return null, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = refreshFiles(); err != nil {
			return vm.LiveValue{}, err
		}
		filesGetter, err := r.NativeFunction("files", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			if err := refreshFiles(); err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: files}, nil
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if _, err = dt.DefineOwnProperty(str("files"), vm.LiveProperty{
			Getter: vm.LiveValue{Object: filesGetter}, Configurable: true, Accessor: true}); err != nil {
			return vm.LiveValue{}, err
		}
		emptyTypes, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = setAll(dt, "types", vm.LiveValue{Object: emptyTypes},
			"dropEffect", str("none"), "effectAllowed", str("uninitialized")); err != nil {
			return vm.LiveValue{}, err
		}
		for _, n := range []string{"clearData", "setData", "setDragImage"} {
			name := n
			if err = method(dt, name, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("dataTransfer."+name, nil)
				return undef, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = method(dt, "getData", 1, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("dataTransfer.getData", nil)
			return str(""), nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: dt}, nil
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("DataTransfer"), vm.LiveProperty{
		Value: vm.LiveValue{Object: dataTransfer}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	worker, err := r.NativeFunction("Worker", 1, true, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		url, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("Worker", []vm.LiveValue{str(url)})
		w, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = setAll(w, "onmessage", null, "onerror", null); err != nil {
			return vm.LiveValue{}, err
		}
		// The worker runs the Blob text the program just built. A real Worker
		// answers every posted message; only a source we have actually captured
		// is answered, and an unknown one is recorded rather than invented.
		workerSource := liveLastBlobText
		answer, known := liveWorkerAnswerFor(workerSource)
		record("worker.source", []vm.LiveValue{num(float64(len(workerSource)))})
		if !known {
			// Keep the text, not just its length: an unanswered worker is an
			// unsettled promise, so the source has to be readable to be closed.
			liveUnrecognisedWorkerSources = append(liveUnrecognisedWorkerSources, workerSource)
			record("worker.source_unrecognised", []vm.LiveValue{num(float64(len(workerSource)))})
		}
		// Delivered through the realm's own setTimeout so the reply takes the
		// same queue and the same turn order as the Node oracle's.
		deliver := func() error {
			fn, err := r.NativeFunction("", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("worker.message", []vm.LiveValue{str(answer.Kind)})
				handler, err := w.Get(str("onmessage"))
				if err != nil {
					return vm.LiveValue{}, err
				}
				callable, ok := handler.Object.(vm.LiveCallable)
				if !ok {
					return undef, nil
				}
				event, err := object()
				if err != nil {
					return vm.LiveValue{}, err
				}
				data := vm.LivePrimitive(vm.Bool(answer.BoolValue))
				if answer.Kind == "string" {
					data = str(answer.StringValue)
				}
				if err = event.Set(str("data"), data); err != nil {
					return vm.LiveValue{}, err
				}
				return callable.Call(undef, []vm.LiveValue{{Object: event}})
			})
			if err != nil {
				return err
			}
			timeout, err := liveHostSetTimeout(r)
			if err != nil {
				return err
			}
			schedule, ok := timeout.Object.(vm.LiveCallable)
			if !ok {
				return fmt.Errorf("worker reply needs a callable setTimeout")
			}
			_, err = schedule.Call(undef, []vm.LiveValue{{Object: fn}, num(0)})
			return err
		}
		// An immediately-invoked worker posts without being messaged.
		if known && answer.OnConstruct {
			if err = deliver(); err != nil {
				return vm.LiveValue{}, err
			}
		}
		if err = method(w, "postMessage", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			record("worker.postMessage", []vm.LiveValue{str(liveTypeOf(arg(args, 0)))})
			if !known || answer.OnConstruct {
				return undef, nil
			}
			if err := deliver(); err != nil {
				return vm.LiveValue{}, err
			}
			return undef, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(w, "terminate", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("worker.terminate", nil)
			return undef, nil
		}); err != nil {
			return vm.LiveValue{}, err
		}
		for _, n := range []string{"addEventListener", "removeEventListener"} {
			name := n
			if err = method(w, name, 2, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				kind, err := text(arg(args, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				record("worker."+name, []vm.LiveValue{str(kind)})
				return undef, nil
			}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: w}, nil
	})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("Worker"), vm.LiveProperty{Value: vm.LiveValue{Object: worker}, Writable: true, Configurable: true})
	return err
}

// liveComputedFontFamily is getComputedStyle(el).fontFamily as real Chrome 155
// on this Mac answers it (no-CDP oracle, evidence/2026-10-26/oracle/sysfonts):
// a plain element is "Times"; the CSS system-font keywords (caption, icon,
// menu, message-box, small-caption, status-bar) all compute to "Arial"; an
// inline font-family is kept. Kasada's headless check sets `font: caption`
// and tests for "Arial" (zqm bit 12).
func liveComputedFontFamily(args []vm.LiveValue, str func(string) vm.LiveValue) string {
	if len(args) == 0 || args[0].Object == nil {
		return "Times"
	}
	styleValue, err := args[0].Object.Get(str("style"))
	if err != nil || styleValue.Object == nil {
		return "Times"
	}
	read := func(name string) string {
		v, err := styleValue.Object.Get(str(name))
		if err != nil || v.Object != nil || v.Primitive.Kind != vm.KindString {
			return ""
		}
		return strings.TrimSpace(v.Primitive.Str)
	}
	if family := read("fontFamily"); family != "" {
		return family
	}
	font := read("font")
	switch strings.ToLower(font) {
	case "":
		return "Times"
	case "caption", "icon", "menu", "message-box", "small-caption", "status-bar":
		return "Arial"
	}
	// "<size> <family...>": the family is everything after the size token.
	fields := strings.Fields(font)
	for i, f := range fields {
		if strings.HasSuffix(f, "px") || strings.HasSuffix(f, "pt") || strings.HasSuffix(f, "em") || strings.HasSuffix(f, "%") {
			if i+1 < len(fields) {
				return strings.Join(fields[i+1:], " ")
			}
		}
	}
	return "Times"
}
